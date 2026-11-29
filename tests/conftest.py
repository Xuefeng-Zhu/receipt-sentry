import pytest


@pytest.fixture(autouse=True)
def _fixed_today(monkeypatch: pytest.MonkeyPatch) -> None:
    """Coverage deadlines depend on 'today'; pin it so the demo receipts stay inside their windows."""
    monkeypatch.setenv("RECALL_SENTRY_TODAY", "2026-11-29")
