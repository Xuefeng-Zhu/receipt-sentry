import json
from pathlib import Path

import httpx

from recall_sentry.llm import KeenableSearchClient
from recall_sentry.policy import PolicyGate


def test_keenable_live_uses_post_json_and_x_api_key(tmp_path: Path) -> None:
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["key"] = request.headers.get("X-API-Key")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"results": [
            {"title": "Acme recall", "url": "https://acme.example/recall", "snippet": "refund"}]})

    gate = PolicyGate(workspace_root=tmp_path, keenable_enabled=True)
    client = KeenableSearchClient(gate=gate, fixtures_dir=tmp_path, mode="live",
                                  api_key="test-placeholder", transport=httpx.MockTransport(handler))
    results = client.search("acme stroller recall")
    assert seen["method"] == "POST"
    assert seen["key"] == "test-placeholder"
    assert seen["body"]["query"] == "acme stroller recall"
    assert [r.url for r in results] == ["https://acme.example/recall"]
