import json
from pathlib import Path

import httpx

from recall_sentry.llm import FallbackSearchClient, KeenableSearchClient, TregSearchClient
from recall_sentry.policy import PolicyGate
from recall_sentry.trace import TraceLogger


def _treg_handler(seen: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["token"] = request.headers.get("X-Treg-Token")
        seen["max_cost"] = request.headers.get("X-Treg-Route-Max-Cost")
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            headers={"X-Treg-Cost-Micro": "3000", "X-Treg-Served-By": "exa"},
            json={"output": {"results": [
                {"title": "Acme stroller recall", "link": "https://acme.example/recall", "description": "free repair kit"}]},
                  "_treg": {"served_by": "exa"}},
        )
    return handler


def _gate(tmp_path: Path, **kw) -> PolicyGate:
    trace = TraceLogger(tmp_path / "trace.jsonl", run_id="t")
    return PolicyGate(workspace_root=tmp_path, trace=trace, **kw)


def test_treg_live_posts_routed_web_search_with_cost_ceiling(tmp_path: Path) -> None:
    seen: dict = {}
    gate = _gate(tmp_path, treg_enabled=True)
    client = TregSearchClient(gate=gate, mode="live", token="test-placeholder",
                              transport=httpx.MockTransport(_treg_handler(seen)))
    hits = client.search("acme stroller recall remedy")
    assert seen["url"] == "https://treg.to/call/treg.web.search"
    assert seen["token"] == "test-placeholder"
    assert float(seen["max_cost"]) > 0
    assert seen["body"]["query"] == "acme stroller recall remedy"
    assert [h.url for h in hits] == ["https://acme.example/recall"]
    assert hits[0].snippet == "free repair kit"
    assert client.spent_micro == 3000
    events = [json.loads(l) for l in (tmp_path / "trace.jsonl").read_text().splitlines()]
    call = [e for e in events if e["event_type"] == "treg_call"][0]
    assert call["data"]["cost_usd"] == 0.003 and call["data"]["served_by"] == "exa"
    assert "test-placeholder" not in (tmp_path / "trace.jsonl").read_text()


def test_treg_stops_at_run_budget(tmp_path: Path) -> None:
    seen: dict = {}
    gate = _gate(tmp_path, treg_enabled=True)
    client = TregSearchClient(gate=gate, mode="live", token="t", run_budget_usd=0.03,
                              max_cost_per_call_usd=0.02, transport=httpx.MockTransport(_treg_handler(seen)))
    assert client.search("one")
    client.spent_micro = 20_000
    assert client.search("two") == []
    assert client.calls == 1


def test_treg_off_in_mock_mode_and_without_token(tmp_path: Path) -> None:
    gate = _gate(tmp_path)
    assert not TregSearchClient(gate=gate, mode="mock", token="t").live_enabled
    assert not TregSearchClient(gate=gate, mode="live", token="").live_enabled
    assert "treg.to" not in gate.allowed_egress_hosts()


def test_fallback_uses_treg_when_keenable_errors(tmp_path: Path) -> None:
    seen: dict = {}
    gate = _gate(tmp_path, keenable_enabled=True, treg_enabled=True)

    def broken(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "down"})

    client = FallbackSearchClient(
        primary=KeenableSearchClient(gate=gate, fixtures_dir=tmp_path, mode="live", api_key="k",
                                     transport=httpx.MockTransport(broken)),
        fallback=TregSearchClient(gate=gate, mode="live", token="t",
                                  transport=httpx.MockTransport(_treg_handler(seen))),
    )
    hits = client.search("acme stroller recall remedy")
    assert [h.url for h in hits] == ["https://acme.example/recall"]
    text = (tmp_path / "trace.jsonl").read_text()
    assert "search_fallback" in text and "treg_call" in text
