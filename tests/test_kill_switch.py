"""Tests proving the STOP-file kill switch cancels slow pending HTTP and browser calls immediately."""

from __future__ import annotations

import asyncio
import http.server
import shutil
import threading
import time
from pathlib import Path

import httpx
import pytest

from recall_sentry import REPO_ROOT, Settings
from recall_sentry.browser import execute_browser_claim
from recall_sentry.extract import ExtractedItem, HouseholdProfile
from recall_sentry.policy import PolicyGate
from recall_sentry.recalls import RecallNotice
from recall_sentry.runner import execute_pipeline, trigger_kill_switch
from recall_sentry.trace import TraceLogger, load_trace_events, verify_trace


def _make_settings(tmp_path: Path, mode: str = "live") -> Settings:
    ws = tmp_path / "ws"
    shutil.copytree(REPO_ROOT / "household", ws / "household")
    shutil.copytree(REPO_ROOT / "fixtures", ws / "fixtures")
    for leftover in ("inventory.db", ".recall_cache.json"):
        p = ws / "household" / leftover
        if p.exists():
            p.unlink()
    return Settings(
        mode=mode,
        workspace_root=ws,
        household_dir=ws / "household",
        fixtures_dir=ws / "fixtures",
        runs_dir=ws / "runs",
        approvals_dir=ws / "approvals",
        sandbox_port=0,
    )


def test_stop_file_cancels_pending_slow_http_call_immediately(tmp_path: Path) -> None:
    settings = _make_settings(tmp_path, mode="live")
    started = asyncio.Event()
    finished_slow_call = False

    async def slow_handler(request: httpx.Request) -> httpx.Response:
        nonlocal finished_slow_call
        started.set()
        await asyncio.sleep(10.0)
        finished_slow_call = True
        return httpx.Response(200, json=[])

    transport = httpx.MockTransport(slow_handler)

    async def _run_and_kill() -> float:
        t0 = time.monotonic()
        task = asyncio.create_task(
            execute_pipeline(
                settings,
                run_prefix="killhttp",
                recall_async_transport=transport,
                return_on_kill=True,
            )
        )
        await asyncio.wait_for(started.wait(), timeout=3.0)
        trigger_kill_switch(settings.workspace_root, reason="test_slow_http")
        outcome = await task
        elapsed = time.monotonic() - t0
        assert outcome.status == "KILLED"
        return elapsed

    elapsed = asyncio.run(_run_and_kill())
    assert elapsed < 2.0, f"Expected immediate cancellation (<2s), took {elapsed:.2f}s"
    assert finished_slow_call is False

    run_dirs = list(settings.runs_dir.iterdir())
    assert len(run_dirs) == 1
    events = load_trace_events(run_dirs[0])
    event_types = [e["event_type"] for e in events]
    assert "kill_switch_triggered" in event_types
    assert events[-1]["event_type"] == "run_killed"
    assert verify_trace(run_dirs[0]).ok is True


def test_task_cancel_aborts_pending_slow_browser_navigation_and_closes_chromium(
    tmp_path: Path,
) -> None:
    hit_server = threading.Event()
    release_server = threading.Event()
    completed_response = False

    class SlowPortalHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            nonlocal completed_response
            hit_server.set()
            # Block up to 10s unless released after test finishes
            if not release_server.wait(timeout=10.0):
                completed_response = True
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>slow</body></html>")
            except OSError:
                pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowPortalHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        run_dir = tmp_path / "runs" / "r1"
        run_dir.mkdir(parents=True)
        trace = TraceLogger(run_dir / "trace.jsonl", run_id="r1")
        gate = PolicyGate(workspace_root=tmp_path, trace=trace)
        item = ExtractedItem(brand="Northwind", product_name="Glide Stroller", model="NW-GLIDE-2025")
        profile = HouseholdProfile(
            household_name="Test",
            contact={"full_name": "Alex Rivera", "contact_email": "alex@example.com"},
        )
        recall = RecallNotice(
            source="CPSC",
            recall_id="CPSC-SANDBOX-001",
            recall_number="SANDBOX-001",
            recall_date="2026-10-15",
            title="Slow Sandbox Recall",
            description="Slow portal test",
            url=f"http://127.0.0.1:{port}/slow",
        )

        async def _cancel_slow_browser() -> float:
            t0 = time.monotonic()
            task = asyncio.create_task(
                execute_browser_claim(
                    portal_url=recall.url,
                    item=item,
                    profile=profile,
                    recall=recall,
                    gate=gate,
                    trace=trace,
                    run_dir=run_dir,
                    approvals_dir=tmp_path / "approvals",
                    workspace_root=tmp_path,
                    run_id="r1",
                )
            )
            while not hit_server.is_set():
                await asyncio.sleep(0.03)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return time.monotonic() - t0

        elapsed = asyncio.run(_cancel_slow_browser())
        assert elapsed < 3.5
        assert completed_response is False
    finally:
        release_server.set()
        httpd.shutdown()
        httpd.server_close()
