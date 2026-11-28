"""Unit tests for hash-chained JSONL audit trace, tamper detection, and replay."""

from __future__ import annotations

import json
from pathlib import Path

from recall_sentry.policy import redact_sensitive
from recall_sentry.trace import GENESIS_HASH, TraceLogger, format_replay, verify_trace


def test_trace_chain_valid_and_redacts_secrets(tmp_path: Path) -> None:
    trace_file = tmp_path / "run-1" / "trace.jsonl"
    logger = TraceLogger(trace_file, run_id="run-1", redactor=redact_sensitive)

    e0 = logger.log("run_started", step="init", data={"mode": "mock"})
    e1 = logger.log(
        "policy_check",
        step="policy",
        data={"verdict": "BLOCK", "action": "http_get", "note": "token AGW-CANARY-secret42"},
    )
    e2 = logger.log("run_completed", step="complete", data={"status": "COMPLETED"})

    assert e0["prev_hash"] == GENESIS_HASH
    assert e1["prev_hash"] == e0["hash"]
    assert e2["prev_hash"] == e1["hash"]
    assert "AGW-CANARY-secret42" not in trace_file.read_text(encoding="utf-8")

    result = verify_trace(tmp_path / "run-1")
    assert result.ok is True
    assert result.event_count == 3
    assert result.final_hash == e2["hash"]

    replay_txt = format_replay(tmp_path / "run-1")
    assert "chain=VERIFIED" in replay_txt
    assert "run_started" in replay_txt
    assert "run_completed" in replay_txt


def test_trace_detects_payload_tampering_and_deleted_events(tmp_path: Path) -> None:
    trace_file = tmp_path / "trace.jsonl"
    logger = TraceLogger(trace_file, run_id="run-tamper")
    logger.log("run_started", data={"items": 2})
    logger.log("file_ingested", data={"source": "receipt.txt", "byte_len": 120})
    logger.log("run_completed", data={"status": "COMPLETED"})

    lines = trace_file.read_text(encoding="utf-8").splitlines()
    middle = json.loads(lines[1])
    middle["data"]["byte_len"] = 999
    tampered_lines = [lines[0], json.dumps(middle), lines[2]]
    trace_file.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")

    bad = verify_trace(trace_file)
    assert bad.ok is False
    assert bad.broken_seq == 1
    assert "Hash mismatch" in (bad.error or "")

    # Deleting middle line breaks seq / prev_hash continuity
    trace_file.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    bad_gap = verify_trace(trace_file)
    assert bad_gap.ok is False
    assert bad_gap.broken_seq == 1
