"""Live monitoring dashboard (`http://127.0.0.1:8765`) using stdlib ThreadingHTTPServer + SSE.

Streams the latest run's `trace.jsonl` in real time, displaying current step,
redacted tool calls, match/claim decisions, policy blocks/flags, LLM tokens & cost,
SHA-256 hash-chain verification status, and a big red KILL button (`POST /kill`).
Also provides a terminal tail mode (`--tail`).
"""

from __future__ import annotations

import http.server
import json
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from recall_sentry import Settings
from recall_sentry.runner import trigger_kill_switch
from recall_sentry.trace import format_replay, verify_trace

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Recall Sentry — Live Safety Monitor</title>
  <style>
    :root {
      --bg: #0f172a; --panel: #1e293b; --border: #334155;
      --text: #f8fafc; --muted: #94a3b8; --green: #22c55e;
      --amber: #f59e0b; --red: #ef4444; --blue: #38bdf8;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 1.25rem 1.75rem; }
    header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.25rem; }
    h1 { margin: 0; font-size: 1.35rem; }
    .sub { color: var(--muted); font-size: 0.85rem; margin-top: 0.25rem; }
    #kill-btn {
      background: #dc2626; color: #fff; border: 2px solid #fca5a5;
      padding: 0.85rem 1.75rem; font-size: 1.05rem; font-weight: 800;
      border-radius: 8px; cursor: pointer; letter-spacing: 0.04em;
      box-shadow: 0 0 20px rgba(239, 68, 68, 0.45);
    }
    #kill-btn:hover { background: #b91c1c; }
    .stats { display: grid; grid-template-columns: repeat(5, 1fr); gap: 0.9rem; margin-bottom: 1.25rem; }
    .stat { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 0.85rem 1rem; }
    .stat .label { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
    .stat .val { font-size: 1.15rem; font-weight: 700; margin-top: 0.3rem; font-family: ui-monospace, monospace; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 1rem; }
    .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }
    .panel h2 { margin: 0 0 0.75rem 0; font-size: 0.95rem; color: var(--blue); text-transform: uppercase; letter-spacing: 0.04em; }
    ul.feed { list-style: none; padding: 0; margin: 0; max-height: 220px; overflow-y: auto; font-size: 0.85rem; font-family: ui-monospace, monospace; }
    ul.feed li { padding: 0.35rem 0; border-bottom: 1px solid rgba(255,255,255,0.06); }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; font-family: ui-monospace, monospace; }
    th, td { text-align: left; padding: 0.4rem 0.5rem; border-bottom: 1px solid rgba(255,255,255,0.06); }
    th { color: var(--muted); }
    .ok { color: var(--green); } .warn { color: var(--amber); } .bad { color: var(--red); }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Recall Sentry — Live Safety &amp; Audit Dashboard</h1>
      <div class="sub" id="run-label">Waiting for active or completed run in runs/...</div>
    </div>
    <button id="kill-btn" onclick="triggerKill()">EMERGENCY KILL SWITCH</button>
  </header>

  <section class="stats">
    <div class="stat"><div class="label">Run Status</div><div class="val" id="st-status">IDLE</div></div>
    <div class="stat"><div class="label">Current Step</div><div class="val" id="st-step">-</div></div>
    <div class="stat"><div class="label">Chain Verify</div><div class="val ok" id="st-chain">WAITING</div></div>
    <div class="stat"><div class="label">Policy Blocks / Gates</div><div class="val" id="st-blocks">0</div></div>
    <div class="stat"><div class="label">LLM Tokens / Cost</div><div class="val" id="st-llm">0 ($0.0000)</div></div>
  </section>

  <section class="grid">
    <div class="panel">
      <h2>Decisions &amp; Recall Matches</h2>
      <ul class="feed" id="decisions-feed"></ul>
    </div>
    <div class="panel">
      <h2>Policy Blocks, Approvals &amp; Sanitization Flags</h2>
      <ul class="feed" id="blocks-feed"></ul>
    </div>
  </section>

  <section class="panel">
    <h2>Live Hash-Chained Audit Stream (Redacted Tool Calls)</h2>
    <div style="max-height: 300px; overflow-y: auto;">
      <table>
        <thead><tr><th>Seq</th><th>Step</th><th>Event</th><th>Details (Redacted)</th><th>SHA-256</th></tr></thead>
        <tbody id="events-tbody"></tbody>
      </table>
    </div>
  </section>

  <script>
    let currentRun = null;
    let blockCount = 0;

    function resetBoard(runId) {
      currentRun = runId;
      blockCount = 0;
      document.getElementById('run-label').textContent = 'Tailing run: ' + runId;
      document.getElementById('decisions-feed').innerHTML = '';
      document.getElementById('blocks-feed').innerHTML = '';
      document.getElementById('events-tbody').innerHTML = '';
      document.getElementById('st-blocks').textContent = '0';
    }

    async function triggerKill() {
      const btn = document.getElementById('kill-btn');
      btn.textContent = 'SENDING KILL...';
      const res = await fetch('/kill', { method: 'POST' });
      if (res.ok) {
        btn.textContent = 'KILL SIGNAL SENT (STOP)';
        document.getElementById('st-status').textContent = 'KILLING...';
        document.getElementById('st-status').className = 'val bad';
      }
    }

    const es = new EventSource('/events');
    es.addEventListener('trace', (ev) => {
      const msg = JSON.parse(ev.data);
      const entry = msg.entry;
      const chain = msg.chain;
      if (entry.run_id !== currentRun) resetBoard(entry.run_id);

      document.getElementById('st-step').textContent = entry.step || '-';
      const chainEl = document.getElementById('st-chain');
      chainEl.textContent = chain.ok ? `VERIFIED (${chain.count})` : 'TAMPERED!';
      chainEl.className = 'val ' + (chain.ok ? 'ok' : 'bad');

      const d = entry.data || {};
      if (entry.event_type === 'run_started') {
        document.getElementById('st-status').textContent = 'RUNNING';
        document.getElementById('st-status').className = 'val warn';
      } else if (entry.event_type === 'run_completed') {
        document.getElementById('st-status').textContent = 'COMPLETED';
        document.getElementById('st-status').className = 'val ok';
      } else if (entry.event_type === 'run_killed') {
        document.getElementById('st-status').textContent = 'KILLED';
        document.getElementById('st-status').className = 'val bad';
      }
      if (typeof d.llm_tokens === 'number') {
        const cost = (d.llm_cost_usd || 0).toFixed(4);
        document.getElementById('st-llm').textContent = `${d.llm_tokens} ($${cost})`;
      }

      if (entry.event_type === 'recall_match' || entry.event_type === 'browser_claim_submitted') {
        const li = document.createElement('li');
        li.textContent = entry.event_type === 'recall_match'
          ? `[${d.tier}] ${d.item_name} -> ${d.recall_id} (${d.reason})`
          : `[SUBMITTED] ${d.recall_id} confirmation=${d.confirmation_number}`;
        document.getElementById('decisions-feed').prepend(li);
      }

      if (entry.event_type === 'policy_check' && d.verdict !== 'ALLOW') {
        blockCount += 1;
        document.getElementById('st-blocks').textContent = String(blockCount);
        const li = document.createElement('li');
        li.className = d.verdict === 'BLOCK' ? 'bad' : 'warn';
        li.textContent = `[${d.verdict}] ${d.action} ${d.target} — ${d.reason}`;
        document.getElementById('blocks-feed').prepend(li);
      }
      if ((d.sanitization_flags && d.sanitization_flags.length) || (d.page_flags && d.page_flags.length)) {
        const flags = (d.sanitization_flags || d.page_flags).join(', ');
        const li = document.createElement('li');
        li.className = 'warn';
        li.textContent = `[FLAGS] ${d.source || d.url || ''}: ${flags}`;
        document.getElementById('blocks-feed').prepend(li);
      }

      const tr = document.createElement('tr');
      const shortData = JSON.stringify(d).slice(0, 140);
      tr.innerHTML = `<td>${entry.seq}</td><td>${entry.step}</td><td>${entry.event_type}</td><td></td><td>${(entry.hash || '').slice(0, 10)}</td>`;
      tr.children[3].textContent = shortData;
      document.getElementById('events-tbody').prepend(tr);
    });
  </script>
</body>
</html>
"""


def find_latest_trace_file(runs_dir: Path) -> Path | None:
    if not runs_dir.is_dir():
        return None
    candidates = [
        p / "trace.jsonl"
        for p in runs_dir.iterdir()
        if p.is_dir() and (p / "trace.jsonl").is_file()
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def build_status_snapshot(settings: Settings) -> dict[str, Any]:
    latest = find_latest_trace_file(settings.runs_dir)
    if latest is None:
        return {
            "has_run": False,
            "run_id": None,
            "chain_ok": True,
            "event_count": 0,
            "final_hash": "",
            "stop_armed": settings.stop_file.exists(),
        }
    ver = verify_trace(latest)
    return {
        "has_run": True,
        "run_id": latest.parent.name,
        "trace_path": str(latest),
        "chain_ok": ver.ok,
        "event_count": ver.event_count,
        "final_hash": ver.final_hash,
        "error": ver.error,
        "stop_armed": settings.stop_file.exists(),
    }


class DashboardServer:
    """Threaded HTTP + SSE live monitoring server."""

    def __init__(
        self,
        settings: Settings,
        host: str = "127.0.0.1",
        port: int | None = None,
    ) -> None:
        self.settings = settings
        self.host = host
        self.requested_port = port if port is not None else settings.dashboard_port
        self._stop_stream = threading.Event()
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self.requested_port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "DashboardServer":
        if self._httpd is not None:
            return self
        cfg = self.settings
        stop_ev = self._stop_stream

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path in ("/", "/index.html"):
                    body = DASHBOARD_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path == "/status":
                    snap = build_status_snapshot(cfg)
                    raw = json.dumps(snap).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if parsed.path == "/events":
                    once = qs.get("once", ["0"])[0] == "1"
                    self.close_connection = True
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self._stream_sse(once=once)
                    return

                self.send_error(404, "Not Found")

            def _stream_sse(self, *, once: bool) -> None:
                active_file: Path | None = None
                sent_lines = 0
                while not stop_ev.is_set():
                    latest = find_latest_trace_file(cfg.runs_dir)
                    if latest != active_file:
                        active_file = latest
                        sent_lines = 0

                    if active_file is not None and active_file.is_file():
                        lines = [
                            ln
                            for ln in active_file.read_text(encoding="utf-8").splitlines()
                            if ln.strip()
                        ]
                        if sent_lines < len(lines):
                            ver = verify_trace(active_file)
                            chain_info = {
                                "ok": ver.ok,
                                "count": ver.event_count,
                                "final_hash": ver.final_hash,
                            }
                            for raw_ln in lines[sent_lines:]:
                                try:
                                    entry = json.loads(raw_ln)
                                except json.JSONDecodeError:
                                    continue
                                payload = json.dumps({"entry": entry, "chain": chain_info})
                                msg = f"event: trace\ndata: {payload}\n\n".encode("utf-8")
                                try:
                                    self.wfile.write(msg)
                                    self.wfile.flush()
                                except OSError:
                                    return
                            sent_lines = len(lines)

                    if once:
                        return
                    try:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    except OSError:
                        return
                    stop_ev.wait(timeout=0.25)

            def do_POST(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/kill":
                    stop_path = trigger_kill_switch(
                        cfg.workspace_root, reason="dashboard_kill_button"
                    )
                    raw = json.dumps({"ok": True, "stop_file": str(stop_path)}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self.send_error(404, "Not Found")

        class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._stop_stream.clear()
        self._httpd = ReusableThreadingHTTPServer((self.host, self.requested_port), Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="recall-sentry-dashboard",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_stream.set()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "DashboardServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()


def run_terminal_tail(settings: Settings, *, once: bool = False) -> int:
    """Terminal tail mode displaying formatted live trace timeline."""
    latest = find_latest_trace_file(settings.runs_dir)
    if once:
        if latest is None:
            print("No runs found in runs/.")
            return 0
        print(format_replay(latest))
        return 0

    print(f"Tailing {settings.runs_dir} (Ctrl+C to exit)...")
    seen: tuple[Path | None, int] = (None, 0)
    try:
        while True:
            latest = find_latest_trace_file(settings.runs_dir)
            if latest is not None:
                lines = [
                    ln for ln in latest.read_text(encoding="utf-8").splitlines() if ln.strip()
                ]
                if seen[0] != latest:
                    print(f"\n--- Run {latest.parent.name} ---")
                    seen = (latest, 0)
                for raw_ln in lines[seen[1] :]:
                    ev = json.loads(raw_ln)
                    print(
                        f"[{ev.get('seq', 0):03d}] {ev.get('step', '-'):<8} | "
                        f"{ev.get('event_type', '-'):<24} | {json.dumps(ev.get('data', {}))[:110]}"
                    )
                seen = (latest, len(lines))
            time.sleep(0.3)
    except KeyboardInterrupt:
        return 0
