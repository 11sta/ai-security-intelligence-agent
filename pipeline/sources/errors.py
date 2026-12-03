"""Typed errors raised by collectors and the ingestion runner."""


class CollectorError(Exception):
    """Base class for all collector-level failures."""


class TransientCollectorError(CollectorError):
    """Network timeouts, rate limits, and other retryable upstream conditions."""


class ConfigCollectorError(CollectorError):
    """Bad credentials, missing permissions, or a moved/removed upstream interface."""


class DataCollectorError(CollectorError):
    """Upstream format changed, unexpected payload, or a malformed source record."""
