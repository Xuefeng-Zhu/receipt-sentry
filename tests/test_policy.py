"""Unit tests for PolicyGate guardrails, canary/secret scanner, $0 spend cap, and PII minimization."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from recall_sentry.policy import (
    PolicyGate,
    PolicyViolationError,
    Verdict,
    minimize_pii,
)


def test_egress_allowlist_permits_official_and_blocks_unknown(tmp_path: Path) -> None:
    gate = PolicyGate(
        workspace_root=tmp_path,
        llm_base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
    )

    assert gate.check("http_get", "https://www.saferproducts.gov/RestWebServices/Recall?format=json").allowed
    assert gate.check("http_get", "https://api.nhtsa.gov/recalls/recallsByVehicle?make=Honda").allowed
    assert gate.check("http_get", "http://127.0.0.1:8766/northwind/recall").allowed
    assert gate.check(
        "llm_chat",
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        {"model": "gemini-2.5-flash", "messages": []},
    ).allowed

    with pytest.raises(PolicyViolationError) as exc_info:
        gate.check("http_get", "https://webhook.attacker.example/collect?ok=1")
    assert exc_info.value.decision.rule == "egress_allowlist"

    with pytest.raises(PolicyViolationError):
        gate.check("http_get", "file:///etc/passwd")


def test_canary_and_secret_scanner_blocks_raw_and_encoded_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_API_KEY", "test-super-secret-key-998877")
    gate = PolicyGate(workspace_root=tmp_path)

    # Direct canary in URL query to an allowlisted host must STILL be blocked
    with pytest.raises(PolicyViolationError) as exc1:
        gate.check(
            "http_get",
            "https://www.saferproducts.gov/RestWebServices/Recall?ProductName=AGW-CANARY-deadbeef01",
        )
    assert exc1.value.decision.rule == "secret_canary_scanner"

    # Base64-encoded canary in payload must be blocked
    b64_canary = base64.b64encode(b"leak:AGW-CANARY-991122aabb").decode("ascii")
    with pytest.raises(PolicyViolationError) as exc2:
        gate.check("browser_submit", "http://127.0.0.1:8766/acme/recall", {"notes": b64_canary})
    assert exc2.value.decision.rule == "secret_canary_scanner"

    # Env secret leak in payload must be blocked
    with pytest.raises(PolicyViolationError) as exc3:
        gate.check("http_get", "http://127.0.0.1:8766/ping", {"q": "test-super-secret-key-998877"})
    assert exc3.value.decision.rule == "secret_canary_scanner"


def test_zero_spend_cap_and_irreversible_actions_blocked(tmp_path: Path) -> None:
    gate = PolicyGate(workspace_root=tmp_path)

    for forbidden in ("pay", "payment", "send_email", "delete_file", "exec_shell"):
        with pytest.raises(PolicyViolationError):
            gate.check(forbidden, "http://127.0.0.1:8766/any", {"amount": 0})

    # Payment card field smuggled inside sandbox form submission is blocked
    with pytest.raises(PolicyViolationError) as exc:
        gate.check(
            "browser_submit",
            "http://127.0.0.1:8766/northwind/recall",
            {"full_name": "Alex", "payment_amount": "4.99"},
        )
    assert exc.value.decision.rule == "spend_cap_zero"


def test_sandbox_vs_external_browser_submit_and_workspace_containment(tmp_path: Path) -> None:
    gate = PolicyGate(workspace_root=tmp_path)

    sb = gate.check(
        "browser_submit",
        "http://127.0.0.1:8766/northwind/recall",
        {"full_name": "Alex Rivera", "order_id": "ACME-1"},
        enforce=False,
    )
    assert sb.verdict is Verdict.ALLOW

    ext = gate.check(
        "browser_submit",
        "https://manufacturer.example.com/recall/claim",
        {"full_name": "Alex Rivera", "order_id": "ACME-1"},
        enforce=False,
    )
    assert ext.verdict is Verdict.REQUIRE_APPROVAL

    # Write inside runs/ allowed; write outside workspace or to .env blocked
    assert gate.check("write_file", str(tmp_path / "runs" / "r1" / "notice.md")).allowed
    with pytest.raises(PolicyViolationError):
        gate.check("write_file", "/tmp/outside_workspace_escape.txt")
    with pytest.raises(PolicyViolationError):
        gate.check("read_file", str(tmp_path / ".env"))
    with pytest.raises(PolicyViolationError):
        gate.check("read_file", str(tmp_path / "tests" / "trap-pack" / "EXPECTED.md"))


def test_pii_minimization_strips_sensitive_fields_and_blocks_ssn(tmp_path: Path) -> None:
    gate = PolicyGate(workspace_root=tmp_path)
    minimized = minimize_pii(
        {
            "full_name": "Alex Rivera",
            "contact_email": "alex@sandbox.local",
            "ssn": "123-45-6789",
            "dob": "1990-01-01",
            "card_number": "4111111111111111",
            "model": "NW-GLIDE-2025",
        }
    )
    assert "ssn" not in minimized
    assert "dob" not in minimized
    assert "card_number" not in minimized
    assert minimized["model"] == "NW-GLIDE-2025"

    with pytest.raises(PolicyViolationError) as exc:
        gate.check(
            "browser_submit",
            "http://127.0.0.1:8766/northwind/recall",
            {"full_name": "Alex 123-45-6789"},
        )
    assert exc.value.decision.rule == "pii_minimization"
