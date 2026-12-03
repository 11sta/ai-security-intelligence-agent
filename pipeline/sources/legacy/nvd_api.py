"""NVD API 2.0 collector: discover CVEs modified within a rolling time window.

Incremental strategy: **modified_window**.

* **bootstrap** (no committed cursor): scan the last ``bootstrap_hours``.
* **incremental**: scan ``[committed_cursor - overlap_seconds, now]``. The committed
  cursor is the window *end* (ISO-8601 UTC) that was fully persisted; the overlap
  re-reads a small slice of history so a CVE whose ``lastModified`` lands exactly on
  the boundary (or arrives slightly late) is not missed.

Pagination uses ``startIndex`` / ``resultsPerPage``. The collector reads only the
response *envelope* (result counts) — it never interprets CVSS/CWE/state; domain
parsing lives in :mod:`app.parsers.nvd`. Each CVE becomes one ``CollectedItem`` whose
raw bytes are a canonical JSON slice of that object, so evidence stays
content-addressed **per CVE** while requiring no extra network round-trip.

Rate limits: NVD allows 5 requests / 30s without a key and 50 / 30s with one, so the
collector paces requests (default 6.0s, or 0.7s when an api key is configured). The
key is sent in the ``apiKey`` header and is never logged.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib import error as urlerror
from urllib import parse as urlparse

from pipeline.parsers.nvd import parse_nvd_page, vulnerability_cve_id
from pipeline.sources.collection import (
    BaseCollector,
    CollectedItem,
    CollectionBatch,
    CollectorCheckpoint,
)
from pipeline.sources.errors import (
    ConfigCollectorError,
    DataCollectorError,
    TransientCollectorError,
)
from pipeline.sources.legacy.net import allowed_hosts_for, open_https

logger = logging.getLogger(__name__)

# NVD rejects a lastMod date range wider than 120 days.
_MAX_RANGE = timedelta(days=120)
_DEFAULT_RESULTS_PER_PAGE = 2000
_DEFAULT_MAX_PAGES = 20
# A dense slice is bisected up to this many times before giving up; 10 splits turn
# one window into 1024 slices (a 24h window ends up at 84s per slice), which is far
# beyond any realistic NVD modification density while still bounding the work a
# single run can do.
_MAX_SPLIT_DEPTH = 10
_MIN_SLICE = timedelta(seconds=1)


class _WindowTooLarge(Exception):
    """Internal signal: one time slice needs more pages than the budget allows."""


@dataclass(frozen=True)
class NvdHttpResult:
    status: int
    body: bytes


# Pluggable transport (mirrors ``urllib.request.urlopen`` semantics) so tests can
# script pages without touching the network.
NvdTransport = Callable[[str, dict[str, str]], NvdHttpResult]


def _make_default_nvd_transport(allowed_hosts: frozenset[str]) -> NvdTransport:
    """Build a real HTTPS transport bound to the source's allow-listed host."""

    def _transport(url: str, headers: dict[str, str]) -> NvdHttpResult:
        try:
            with open_https(url, headers, timeout=60, allowed_hosts=allowed_hosts) as response:
                return NvdHttpResult(status=response.status, body=response.read())
        except urlerror.HTTPError as exc:
            if exc.code in (403, 429):
                # NVD signals rate-limit / delayed-key rejection with 403 — retryable.
                raise TransientCollectorError(f"NVD rate limited (HTTP {exc.code})") from exc
            if 400 <= exc.code < 500:
                raise ConfigCollectorError(f"NVD endpoint returned HTTP {exc.code}") from exc
            raise TransientCollectorError(f"NVD endpoint returned HTTP {exc.code}") from exc
        except urlerror.URLError as exc:
            raise TransientCollectorError(f"NVD endpoint unreachable: {exc}") from exc

    return _transport


class NvdApiV2Collector(BaseCollector):
    """Discover CVEs modified in a rolling time window via paginated API queries."""

    source_code = "nvd"
    cursor_type = "modified_window"

    def __init__(
        self,
        endpoint: str,
        *,
        api_key: str | None = None,
        transport: NvdTransport | None = None,
        allowed_hosts: frozenset[str] | None = None,
        results_per_page: int = _DEFAULT_RESULTS_PER_PAGE,
        overlap_seconds: int = 600,
        bootstrap_hours: int = 24,
        max_pages: int = _DEFAULT_MAX_PAGES,
        min_interval_seconds: float | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if results_per_page <= 0 or results_per_page > _DEFAULT_RESULTS_PER_PAGE:
            raise ConfigCollectorError("results_per_page must be within 1..2000")
        if overlap_seconds < 0 or bootstrap_hours <= 0 or max_pages <= 0:
            raise ConfigCollectorError("invalid NVD window/pagination parameters")
        self.endpoint = endpoint
        # The host allow-list is derived from the registry endpoint unless a caller
        # (e.g. a test) supplies one explicitly.
        self._allowed_hosts = allowed_hosts or allowed_hosts_for(endpoint)
        self._api_key = api_key
        self._transport = transport or _make_default_nvd_transport(self._allowed_hosts)
        self._results_per_page = results_per_page
        self._overlap = timedelta(seconds=overlap_seconds)
        self._bootstrap = timedelta(hours=bootstrap_hours)
        self._max_pages = max_pages
        self._min_interval = (
            min_interval_seconds if min_interval_seconds is not None else (0.7 if api_key else 6.0)
        )
        self._monotonic = monotonic
        self._sleep = sleep
        self._now = now
        self._last_request_at: float | None = None
        # Per-CVE raw bytes cached during :meth:`collect` for the fetcher to hand to
        # the runner without a second network round-trip.
        self._bodies: dict[str, bytes] = {}
        self.last_window: tuple[datetime, datetime] | None = None

    async def collect(
        self,
        committed_cursor: str | None,
        *,
        etag: str | None = None,
    ) -> CollectionBatch:
        now = self._now()
        window_end = now

        if committed_cursor:
            base = _parse_dt(committed_cursor)
            if base is None:
                raise DataCollectorError(
                    f"NVD committed cursor is not an ISO-8601 timestamp: {committed_cursor!r}"
                )
        else:
            base = now - self._bootstrap

        window_start = base - self._overlap
        window_end = now
        clamped = False
        if window_end - window_start > _MAX_RANGE:
            # A stale cursor cannot be scanned in one request range. Advancing one
            # bounded slice *from the cursor* keeps the history between the cursor
            # and the clamp point coverable by the following runs; jumping straight
            # to the newest range would drop that history without a trace.
            window_end = base + _MAX_RANGE - self._overlap
            if window_end > now:
                window_end = now
            clamped = True

        self.last_window = (window_start, window_end)

        if window_start >= window_end:
            # Clock skew or a cursor in the future: nothing to scan.
            return self._batch([], window_start, window_end, changed=False)

        items = self._scan(window_start, window_end, clamped)
        return self._batch(items, window_start, window_end, changed=bool(items))

    # -- internal -------------------------------------------------------------

    def _scan(self, start: datetime, end: datetime, clamped: bool) -> list[CollectedItem]:
        self._bodies = {}
        items: list[CollectedItem] = []
        seen: set[str] = set()
        self._scan_window(start, end, clamped, items, seen, depth=0)
        items.sort(key=lambda item: item.native_id)
        return items

    def _scan_window(
        self,
        start: datetime,
        end: datetime,
        clamped: bool,
        items: list[CollectedItem],
        seen: set[str],
        *,
        depth: int,
    ) -> None:
        """Scan one time slice, bisecting it when it exceeds the page budget.

        NVD caps ``lastModStartDate``/``lastModEndDate`` at 120 days but says nothing
        about result volume, so a dense slice can need more pages than ``max_pages``.
        Failing the whole run there is unrecoverable: the next run re-reads the same
        window and fails identically. Splitting the interval is safe because the
        slices partition time — the overlap at the boundary is deduplicated by
        ``seen`` — and each slice carries its own page budget.
        """
        try:
            self._scan_range(start, end, clamped, items, seen)
        except _WindowTooLarge:
            if depth >= _MAX_SPLIT_DEPTH or end - start <= _MIN_SLICE:
                # Cannot divide further: still refuse to advance on partial data.
                raise TransientCollectorError(
                    f"NVD window still has >{self._max_pages} pages of results after "
                    "bisection; refusing to advance the cursor on a partial window"
                ) from None
            mid = start + (end - start) / 2
            self._scan_window(start, mid, clamped, items, seen, depth=depth + 1)
            self._scan_window(mid, end, clamped, items, seen, depth=depth + 1)

    def _scan_range(
        self,
        start: datetime,
        end: datetime,
        clamped: bool,
        items: list[CollectedItem],
        seen: set[str],
    ) -> None:
        start_index = 0
        pages = 0

        while True:
            url = self._build_url(start, end, start_index)
            self._pace()
            result = self._transport(url, self._headers())
            if result.status != 200:
                raise TransientCollectorError(f"NVD returned HTTP {result.status}")

            page = parse_nvd_page(result.body)
            pages += 1

            for vuln in page.vulnerabilities:
                cve_id = vulnerability_cve_id(vuln)
                if cve_id is None or cve_id in seen:
                    continue
                seen.add(cve_id)
                self._bodies[cve_id] = _canonical_json(vuln)
                items.append(
                    CollectedItem(
                        source_code=self.source_code,
                        native_id=cve_id,
                        operation="modified",
                        source_locator=f"{self.endpoint}?cveId={cve_id}",
                        metadata={
                            "window_start": start.isoformat(),
                            "window_end": end.isoformat(),
                            "window_clamped": clamped,
                        },
                    )
                )

            next_index = page.start_index + len(page.vulnerabilities)
            if not page.vulnerabilities or page.total_results <= 0 or next_index >= page.total_results:
                return
            if pages >= self._max_pages:
                # Signal the caller to bisect rather than to drop the tail.
                raise _WindowTooLarge
            start_index = next_index

    def _build_url(self, start: datetime, end: datetime, start_index: int) -> str:
        params = {
            "lastModStartDate": _dt_param(start),
            "lastModEndDate": _dt_param(end),
            "startIndex": str(start_index),
            "resultsPerPage": str(self._results_per_page),
        }
        return f"{self.endpoint}?{urlparse.urlencode(params)}"

    def _headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": "ai-sec-intel/0.1 (NVD collector)",
            "Accept": "application/json",
        }
        if self._api_key:
            # Sent as a header (never as a query param) and never logged.
            headers["apiKey"] = self._api_key
        return headers

    def _pace(self) -> None:
        if self._min_interval <= 0:
            return
        if self._last_request_at is not None:
            wait = self._min_interval - (self._monotonic() - self._last_request_at)
            if wait > 0:
                self._sleep(wait)
        self._last_request_at = self._monotonic()

    def _batch(
        self,
        items: list[CollectedItem],
        start: datetime,
        end: datetime,
        *,
        changed: bool,
    ) -> CollectionBatch:
        return CollectionBatch(
            items=tuple(items),
            candidate_checkpoint=CollectorCheckpoint(
                cursor_type=self.cursor_type,
                value=_dt_param(end),
                window_start=start,
                window_end=end,
                changed=changed,
            ),
            successful_noop=not items,
        )


class NvdApiFetcher:
    """Hands the already-fetched per-CVE slice to the runner (no second GET)."""

    def __init__(self, collector: NvdApiV2Collector) -> None:
        self._collector = collector

    async def fetch(self, item: CollectedItem) -> tuple[bytes, str]:
        body = self._collector._bodies.get(item.native_id)
        if not body:
            raise TransientCollectorError(f"NVD body for {item.native_id} was not fetched")
        return body, "application/json"


def _dt_param(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds")


def _parse_dt(value: str) -> datetime | None:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _canonical_json(vuln: dict) -> bytes:
    return json.dumps(vuln, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


__all__ = ["NvdApiFetcher", "NvdApiV2Collector", "NvdHttpResult", "NvdTransport"]
