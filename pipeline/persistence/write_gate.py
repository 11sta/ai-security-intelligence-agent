"""Non-blocking, transaction-scoped MVP writer gate shared by all sources.

One global gate prevents cross-entity lock-order cycles and first-insert races.
This intentionally serializes ingestion writes (and runner discovery) for the MVP;
it is not a scalable per-entity scheduler. Busy work fails explicitly, never spins.
"""

from sqlalchemy import text
from sqlalchemy.orm import Session


class IngestionBusyError(RuntimeError):
    """Another transaction owns the ingestion writer gate; no work was applied."""


def acquire_write_gate(session: Session) -> None:
    if session.get_bind().dialect.name != "postgresql":
        return
    acquired = session.scalar(
        text("SELECT pg_try_advisory_xact_lock(:namespace, :gate)"),
        {"namespace": 1095322708, "gate": 1},
    )
    if not acquired:
        raise IngestionBusyError("ingestion writer busy; retry only after explicit scheduling")
