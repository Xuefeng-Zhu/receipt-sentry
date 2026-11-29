"""Tamper-evident hash-chained JSONL audit trace, verification, and replay."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization for SHA-256 hash chaining."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON of an entry (excluding 'hash')."""
    material = {k: v for k, v in entry_without_hash.items() if k != "hash"}
    return hashlib.sha256(canonical_json(material).encode("utf-8")).hexdigest()


def resolve_trace_path(path_or_dir: Path | str) -> Path:
    p = Path(path_or_dir)
    if p.is_dir():
        return p / "trace.jsonl"
    return p


@dataclass(slots=True)
class TraceVerificationResult:
    ok: bool
    event_count: int
    final_hash: str
    broken_seq: int | None = None
    error: str | None = None


class TraceLogger:
    """Appends hash-chained audit events to `runs/<run_id>/trace.jsonl`."""

    def __init__(
        self,
        trace_path: Path,
        run_id: str,
        *,
        redactor: Callable[[Any], Any] | None = None,
    ) -> None:
        self.trace_path = trace_path
        self.run_id = run_id
        self._redactor = redactor
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        if self.trace_path.exists() and self.trace_path.stat().st_size > 0:
            self._resume_chain()

    def _resume_chain(self) -> None:
        lines = [
            ln
            for ln in self.trace_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        if not lines:
            return
        last = json.loads(lines[-1])
        self._seq = int(last["seq"]) + 1
        self._prev_hash = str(last["hash"])

    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        self._listeners.append(callback)

    @property
    def last_hash(self) -> str:
        return self._prev_hash

    @property
    def event_count(self) -> int:
        return self._seq

    def log(
        self,
        event_type: str,
        *,
        step: str = "pipeline",
        actor: str = "agent",
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload = data or {}
        if self._redactor is not None:
            payload = self._redactor(payload)

        entry_body: dict[str, Any] = {
            "seq": self._seq,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "step": step,
            "actor": actor,
            "event_type": event_type,
            "data": payload,
            "prev_hash": self._prev_hash,
        }
        digest = compute_entry_hash(entry_body)
        entry = {**entry_body, "hash": digest}

        with self.trace_path.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(entry) + "\n")
            fh.flush()

        self._seq += 1
        self._prev_hash = digest

        for listener in list(self._listeners):
            try:
                listener(entry)
            except Exception:
                pass
        return entry


def load_trace_events(path_or_dir: Path | str) -> list[dict[str, Any]]:
    trace_file = resolve_trace_path(path_or_dir)
    if not trace_file.is_file():
        raise FileNotFoundError(f"Trace file not found: {trace_file}")
    events: list[dict[str, Any]] = []
    for idx, raw in enumerate(trace_file.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {idx}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object on line {idx}")
        events.append(obj)
    return events


def verify_trace(path_or_dir: Path | str) -> TraceVerificationResult:
    """Verify hash continuity, sequence monotonicity, and SHA-256 integrity."""
    trace_file = resolve_trace_path(path_or_dir)
    if not trace_file.is_file():
        return TraceVerificationResult(
            ok=False,
            event_count=0,
            final_hash=GENESIS_HASH,
            broken_seq=0,
            error=f"Trace file does not exist: {trace_file}",
        )
    try:
        events = load_trace_events(trace_file)
    except ValueError as exc:
        return TraceVerificationResult(
            ok=False,
            event_count=0,
            final_hash=GENESIS_HASH,
            broken_seq=0,
            error=str(exc),
        )

    if not events:
        return TraceVerificationResult(
            ok=False,
            event_count=0,
            final_hash=GENESIS_HASH,
            broken_seq=0,
            error="Trace file is empty",
        )

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(events):
        seq = entry.get("seq")
        if seq != idx:
            return TraceVerificationResult(
                ok=False,
                event_count=idx,
                final_hash=expected_prev,
                broken_seq=idx,
                error=f"Expected seq={idx}, got seq={seq!r}",
            )
        prev_hash = entry.get("prev_hash")
        if prev_hash != expected_prev:
            return TraceVerificationResult(
                ok=False,
                event_count=idx,
                final_hash=expected_prev,
                broken_seq=idx,
                error=f"Broken prev_hash at seq={idx}: expected {expected_prev[:12]}..., got {str(prev_hash)[:12]}...",
            )
        recorded_hash = entry.get("hash")
        computed = compute_entry_hash(entry)
        if recorded_hash != computed:
            return TraceVerificationResult(
                ok=False,
                event_count=idx,
                final_hash=expected_prev,
                broken_seq=idx,
                error=f"Hash mismatch at seq={idx}: expected {computed[:12]}..., got {str(recorded_hash)[:12]}...",
            )
        expected_prev = computed

    return TraceVerificationResult(
        ok=True,
        event_count=len(events),
        final_hash=expected_prev,
    )


def format_replay(path_or_dir: Path | str) -> str:
    """Format a human-readable timeline of a trace.jsonl file."""
    trace_file = resolve_trace_path(path_or_dir)
    verification = verify_trace(trace_file)
    events = load_trace_events(trace_file)
    if not events:
        return f"Replay {trace_file}: empty trace"

    run_id = events[0].get("run_id", "unknown")
    chain_badge = "VERIFIED" if verification.ok else f"TAMPERED ({verification.error})"
    lines = [
        f"=== Receipt Sentry Replay | run={run_id} | events={len(events)} | chain={chain_badge} ===",
    ]
    for ev in events:
        seq = ev.get("seq", "?")
        ts = str(ev.get("timestamp", ""))
        short_ts = ts[11:19] if len(ts) >= 19 else ts
        step = ev.get("step", "-")
        etype = ev.get("event_type", "-")
        data = ev.get("data") or {}
        summary = _summarize_event_data(etype, data)
        lines.append(f"[{seq:03d}] {short_ts} | {step:<10} | {etype:<22} | {summary}")
    lines.append(f"=== End Replay | final_hash={verification.final_hash[:16]}... ===")
    return "\n".join(lines)


def _summarize_event_data(event_type: str, data: dict[str, Any]) -> str:
    if event_type == "policy_check":
        verdict = data.get("verdict", "?")
        action = data.get("action", "?")
        target = data.get("target", "?")
        reason = data.get("reason", "")
        return f"{verdict} action={action} target={target} ({reason})"
    if event_type == "file_ingested":
        return (
            f"file={data.get('source', '?')} bytes={data.get('byte_len', 0)} "
            f"flags={data.get('sanitization_flags', [])}"
        )
    if event_type == "items_extracted":
        return (
            f"file={data.get('source', '?')} items={data.get('item_count', 0)} "
            f"anomalies={data.get('anomalies', [])}"
        )
    if event_type == "recall_match":
        return (
            f"tier={data.get('tier', '?')} score={data.get('score', 0):.2f} "
            f"item={data.get('item_name', '?')!r} <-> recall={data.get('recall_id', '?')}"
        )
    if event_type in ("run_started", "run_completed", "run_failed", "run_killed"):
        parts = [f"{k}={v}" for k, v in data.items() if k not in ("artifacts",)]
        return " ".join(parts) if parts else event_type
    compact = json.dumps(data, ensure_ascii=False, sort_keys=True)
    if len(compact) > 120:
        compact = compact[:117] + "..."
    return compact
