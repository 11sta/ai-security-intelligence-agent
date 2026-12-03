"""Manual-review capture only. No database, cursor, source activation or C indexing."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib import request
from urllib.error import HTTPError
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from app.collectors.errors import CollectorError, ConfigCollectorError
from app.collectors.net import allowed_hosts_for, validate_https_url
from app.parsers.arxiv import MAX_FEED_BYTES, parse_arxiv_feed
from app.storage.raw_store import RawEvidenceStore, RawObjectRef


@dataclass(frozen=True)
class ReviewSource:
    url: str
    provider: str
    category: str
    kind: str
    title: str
    max_bytes: int
    repository: str = ""


# Explicit capture-only registration. NOT configs/sources.yaml or a running adapter.
# CLI accepts only these keys, never arbitrary URLs, credentials or paging links.
SOURCES = {
    "ollama_vendor": ReviewSource(
        "https://api.github.com/repos/ollama/ollama/security-advisories?state=published&sort=updated&direction=desc&per_page=100",
        "Ollama project maintainers",
        "厂商公告候选",
        "repository_advisories",
        "Ollama advisories",
        6_000_000,
        "ollama/ollama",
    ),
    "vllm_vendor": ReviewSource(
        "https://api.github.com/repos/vllm-project/vllm/security-advisories?state=published&sort=updated&direction=desc&per_page=100",
        "vLLM project maintainers",
        "厂商公告候选",
        "repository_advisories",
        "vLLM advisories",
        6_000_000,
        "vllm-project/vllm",
    ),
    "nist_aml_2025": ReviewSource(
        "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf",
        "NIST",
        "技术报告（标准类归属待人工确认）",
        "pdf",
        "Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations",
        12_000_000,
    ),
    "cac_genai_2023": ReviewSource(
        "https://www.cac.gov.cn/2023-07/13/c_1690898327029107.htm",
        "国家互联网信息办公室",
        "政策法规候选",
        "html",
        "生成式人工智能服务管理暂行办法（2023 原始公布页，非现行性核验）",
        3_000_000,
    ),
}


def batch_path(name: str) -> Path:
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", name) is None:
        raise ValueError("invalid review batch name")
    root = Path("data/review-batches").resolve()
    result = root / name
    if not result.resolve().is_relative_to(root):
        raise ValueError("review batch path escapes root")
    result.mkdir(parents=True, exist_ok=True)
    return result


def _write_new(path: Path, content: bytes) -> None:
    if not path.resolve().is_relative_to(Path("data/review-batches").resolve()):
        raise ValueError("review output escapes root")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(content)


def _json_new(path: Path, payload: dict) -> None:
    _write_new(path, json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2).encode())


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ConfigCollectorError("redirect requires a separately verified capture endpoint")


def capture_source(batch: str, code: str) -> dict:
    definition = SOURCES[code]
    parts = urlsplit(definition.url)
    validate_https_url(definition.url, allowed_hosts_for(definition.url))
    if parts.username or parts.password or parts.port not in {None, 443}:
        raise ValueError("invalid registered capture authority")
    directory = batch_path(batch)
    started = datetime.now(UTC).isoformat()
    # Reservation makes a second attempt in the same batch fail BEFORE any network.
    # Interrupted/failed attempts remain evidence; no automatic retry or continuation.
    _json_new(directory / f"{code}.attempt.json", {"started_at": started, "source_code": code})
    headers = {
        "User-Agent": "ai-sec-intel/0.1 manual-review-capture",
        "Accept-Encoding": "identity",
    }
    if definition.kind == "repository_advisories":
        headers.update(
            Accept="application/vnd.github+json", **{"X-GitHub-Api-Version": "2022-11-28"}
        )
    status = 0
    error_type = None
    content = b""
    media_type = "application/octet-stream"
    link = ""
    charset = "utf-8"
    try:
        opener = request.build_opener(_NoRedirect())
        with opener.open(request.Request(definition.url, headers=headers), timeout=20) as response:
            status = response.status
            media_type = response.headers.get_content_type()
            charset = response.headers.get_content_charset() or "utf-8"
            link = response.headers.get("Link", "")[:8192]
            content = response.read(definition.max_bytes + 1)
    except HTTPError as exc:
        status = exc.code
        error_type = type(exc).__name__
        media_type = exc.headers.get_content_type() if exc.headers else media_type
        content = exc.read(min(definition.max_bytes, 200_000) + 1)
        exc.close()
    except (CollectorError, OSError) as exc:
        error_type = type(exc).__name__
    oversized = len(content) > definition.max_bytes
    raw = (
        RawEvidenceStore().put(
            source_code=code, native_id="review-snapshot", content=content, content_type=media_type
        )
        if content
        else None
    )
    result = {
        "schema": "a-manual-capture-v1",
        "source_code": code,
        "definition": asdict(definition),
        "started_at": started,
        "received_at": datetime.now(UTC).isoformat(),
        "status": "CAPTURED_PENDING_HUMAN"
        if status == 200 and content and not oversized and not error_type
        else "PAUSED_CAPTURE",
        "http_status": status,
        "error_type": error_type,
        "raw": asdict(raw) if raw else None,
        "oversized_prefix": oversized,
        "link_header": link,
        "charset": charset,
        "request_attempts": 1,
        "human_decision": None,
        "database_written": False,
        "index_triggered": False,
        "source_enabled": False,
    }
    _json_new(directory / f"{code}.capture.json", result)
    return result


class _PlainPreview(HTMLParser):
    """Display-only text extraction; never execute upstream HTML/scripts or URLs."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.fragments = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "head"}:
            self.skip += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style", "head"} and self.skip:
            self.skip -= 1

    def handle_data(self, text):
        if not self.skip and text.strip():
            self.fragments.append(text.strip())


def _csv_safe(value: object) -> str:
    text = str(value) if value is not None else ""
    # Excel/LibreOffice formula injection; exact original remains in raw/TXT.
    return (
        "'" + text
        if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n"))
        else text
    )


def advisory_items(content: bytes, definition: ReviewSource) -> list[dict]:
    payload = json.loads(content)
    if not isinstance(payload, list):
        raise TypeError("repository advisory response must be a list")
    if len(payload) > 100:
        raise ValueError("single-page response exceeds advertised limit")
    items = []
    seen = set()
    for row in payload:
        if not isinstance(row, dict):
            raise TypeError("invalid advisory item")
        ghsa = row.get("ghsa_id")
        if (
            not isinstance(ghsa, str)
            or re.fullmatch(r"GHSA-[23456789cfghjmpqrvwx]{4}(-[23456789cfghjmpqrvwx]{4}){2}", ghsa)
            is None
            or ghsa in seen
        ):
            raise ValueError("invalid/duplicate GHSA identifier")
        seen.add(ghsa)
        canonical = f"https://github.com/{definition.repository}/security/advisories/{ghsa}"
        if row.get("html_url") != canonical or row.get("state") != "published":
            raise ValueError("advisory origin/state differs from registered repository")
        title = row.get("summary")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("missing advisory summary")
        cve = row.get("cve_id")
        if cve is not None and (
            not isinstance(cve, str) or re.fullmatch(r"CVE-\d{4}-\d{4,}", cve) is None
        ):
            raise ValueError("invalid CVE identifier")
        items.append(
            {
                "native_id": ghsa,
                "title": title,
                "url": canonical,
                "cve_id": cve,
                "published_at": row.get("published_at"),
                "modified_at": row.get("updated_at"),
                "text": json.dumps(row, ensure_ascii=False, indent=2),
                "limitations": "厂商仓库原始公告；关联/AI分类/影响范围待人审；未做富化/入库",
            }
        )
    return items


def assemble(batch: str, *, paper_raw: str | None = None, paper_hash: str | None = None) -> dict:
    directory = batch_path(batch)
    if (directory / "manifest.json").exists():
        raise ValueError("assembled batch is immutable; do not overwrite human review")
    if bool(paper_raw) != bool(paper_hash):
        raise ValueError("paper raw and hash must be supplied together")
    rows = []
    files = {}
    captures = []

    def add_item(code, category, item, raw, received_at):
        item_id = str(
            uuid5(NAMESPACE_URL, f"manual-review:{code}:{item['native_id']}:{raw['sha256']}")
        )
        relative = f"items/{item_id}.txt"
        text = f"待人工校验，不是已批准入库数据\n来源: {code}\n类别候选: {category}\n标题: {item['title']}\n原文 SHA256: {raw['sha256']}\nURL: {item['url']}\n边界: {item['limitations']}\n\n{item['text']}\n"
        _write_new(directory / relative, text.encode())
        files[relative] = hashlib.sha256(text.encode()).hexdigest()
        rows.append(
            {
                "条目ID": item_id,
                "来源": code,
                "类别候选": category,
                "原始编号": item["native_id"],
                "标题": item["title"],
                "原始URL": item["url"],
                "上游发布时间": item.get("published_at"),
                "上游修改时间": item.get("modified_at"),
                "采集接收UTC": received_at,
                "原文SHA256": raw["sha256"],
                "原文文件": raw["uri"],
                "审阅文本": relative,
                "已提供CVE编号": item.get("cve_id"),
                "边界说明": item["limitations"],
                "人工结论": "",
                "人工备注": "",
            }
        )

    for code, definition in SOURCES.items():
        receipt_path = directory / f"{code}.capture.json"
        if not receipt_path.exists():
            captures.append({"source_code": code, "status": "NOT_CAPTURED", "items": 0})
            continue
        with receipt_path.open("rb") as stream:
            receipt_bytes = stream.read(64_001)
        if len(receipt_bytes) > 64_000:
            raise ValueError("capture receipt exceeds byte budget")
        files[receipt_path.name] = hashlib.sha256(receipt_bytes).hexdigest()
        receipt = json.loads(receipt_bytes)
        count = 0
        rows_before = len(rows)
        capture_status = receipt["status"]
        try:
            if (
                receipt["definition"] != asdict(definition)
                or receipt.get("database_written") is not False
            ):
                raise ValueError("capture contract differs from registration")
            if capture_status != "CAPTURED_PENDING_HUMAN":
                raise ValueError("capture did not complete")
            raw = RawObjectRef(**receipt["raw"])
            if raw.size > definition.max_bytes:
                raise ValueError("raw size exceeds source budget")
            content = RawEvidenceStore().get(raw)
            if definition.kind == "repository_advisories":
                items = advisory_items(content, definition)
                has_next = (
                    re.search(r'rel\s*=\s*["\']?next', receipt["link_header"], re.IGNORECASE)
                    is not None
                )
                for item in items:
                    item["limitations"] += "；单页采样非历史全量" + (
                        "，存在下一页，未继续翻页" if has_next else "，本次未见 next 链接"
                    )
            elif definition.kind == "pdf":
                if not content.startswith(b"%PDF-"):
                    raise ValueError("expected PDF bytes")
                attachment = f"attachments/{code}.pdf"
                _write_new(directory / attachment, content)
                files[attachment] = raw.sha256
                items = [
                    {
                        "native_id": code,
                        "title": definition.title,
                        "url": definition.url,
                        "text": f"未进行PDF解析，请审阅原始附件 {attachment}",
                        "limitations": "NIST技术报告，不冒充ISO/GB正式标准；未解析全文/核验现行性",
                    }
                ]
            else:
                charset = receipt["charset"].lower()
                if charset not in {"utf-8", "utf8", "gb2312", "gbk"}:
                    raise ValueError("unverified HTML charset")
                preview = _PlainPreview()
                preview.feed(content.decode(charset))
                text = "\n".join(preview.fragments)
                if "生成式人工智能服务管理暂行办法" not in text:
                    raise ValueError("expected policy text not present")
                items = [
                    {
                        "native_id": code,
                        "title": definition.title,
                        "url": definition.url,
                        "text": text,
                        "limitations": "仅2023原始公布页；预览可能含导航；全文/现行性待人工核验",
                    }
                ]
            for item in items:
                add_item(code, definition.category, item, receipt["raw"], receipt["received_at"])
            count = len(items)
        except (CollectorError, OSError, TypeError, ValueError, KeyError) as exc:
            capture_status = "PAUSED_REVIEW:" + type(exc).__name__
            count = len(rows) - rows_before
        captures.append({"source_code": code, "status": capture_status, "items": count})

    if paper_raw:
        path = Path(paper_raw).resolve()
        if not path.is_relative_to(Path("data/raw").resolve()):
            raise ValueError("paper sample must be inside raw root")
        with path.open("rb") as stream:
            content = stream.read(MAX_FEED_BYTES + 1)
        if hashlib.sha256(content).hexdigest() != paper_hash:
            raise ValueError("paper raw SHA256 mismatch")
        papers = parse_arxiv_feed(content)
        raw = {"sha256": paper_hash, "uri": str(path)}
        for paper in papers:
            add_item(
                "arxiv_ai_security",
                "论文摘要候选",
                {
                    "native_id": paper.native_id,
                    "title": paper.title,
                    "url": str(paper.canonical_url),
                    "published_at": paper.published_at.isoformat(),
                    "modified_at": paper.modified_at.isoformat(),
                    "text": paper.body_text,
                    "limitations": "复用前轮原文；摘要不是全文；未填人工标签或复用规则建议为标签",
                },
                raw,
                "见前轮采集回执（本轮未重新请求）",
            )
        captures.append(
            {
                "source_code": "arxiv_ai_security",
                "status": "REUSED_RAW_PENDING_HUMAN",
                "items": len(papers),
            }
        )

    fields = list(rows[0]) if rows else ["条目ID", "人工结论", "人工备注"]
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    writer.writerows({key: _csv_safe(value) for key, value in row.items()} for row in rows)
    csv_bytes = buffer.getvalue().encode("utf-8-sig")
    _write_new(directory / "人工校验清单.csv", csv_bytes)
    files["人工校验清单.csv"] = hashlib.sha256(csv_bytes).hexdigest()
    lines = [
        "# 待人工校验采集批次",
        "",
        f"批次：{batch}。条目 {len(rows)}。**未入库，未触发索引，未获人工批准。**",
        "",
        "先查看人工校验清单.csv；审阅文本是TXT，不执行原文脚本；PDF附件未解析。请另存为人工校验结果.csv填写结论/备注，保留原始模板和manifest不变。",
        "",
        "厂商单页/历史资料/论文摘要均注明边界，不能当持续监测或分类准确率证明。数据不作自动入库授权；审核后还须明确确认批次和准入范围。",
        "",
        "| 来源 | 状态 | 条目数 |",
        "|---|---|---|",
    ]
    lines.extend(
        f"| {capture['source_code']} | {capture['status']} | {capture['items']} |"
        for capture in captures
    )
    index_bytes = ("\n".join(lines) + "\n").encode()
    _write_new(directory / "人工校验入口.md", index_bytes)
    files["人工校验入口.md"] = hashlib.sha256(index_bytes).hexdigest()
    manifest = {
        "schema": "a-human-review-batch-v1",
        "batch": batch,
        "items": len(rows),
        "captures": captures,
        "files": files,
        "human_approval": None,
        "database_written": False,
        "index_triggered": False,
        "scope": "capture/review export only; no C delivery, full-source coverage or truth claim",
    }
    _json_new(directory / "manifest.json", manifest)
    return {
        "batch": batch,
        "directory": str(directory),
        "items": len(rows),
        "captures": captures,
        "manifest_sha256": hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest(),
        "database_written": False,
        "human_approval": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source", choices=sorted(SOURCES))
    mode.add_argument("--assemble", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--paper-raw")
    parser.add_argument("--paper-sha256")
    args = parser.parse_args(argv)
    if args.source and not args.live:
        parser.error("capture requires explicit --live")
    if args.assemble and args.live:
        parser.error("assembly is offline; --live is not allowed")
    try:
        result = (
            capture_source(args.batch, args.source)
            if args.source
            else assemble(args.batch, paper_raw=args.paper_raw, paper_hash=args.paper_sha256)
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result.get("status") != "PAUSED_CAPTURE" else 1
    except (CollectorError, OSError, TypeError, ValueError, KeyError) as exc:
        print(json.dumps({"status": "paused", "error_type": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
