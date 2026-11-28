# Committed Example Run Traces

Runtime directories `runs/` and `approvals/` are gitignored; this `traces/` folder contains two real, verifiable runs captured from Recall Sentry:

1. **[`demo-completed/`](demo-completed/)**: Full offline `python -m recall_sentry demo` run:
   - [`trace.jsonl`](demo-completed/trace.jsonl) — 63 SHA-256 hash-chained audit events (`run_started` -> `file_ingested` -> `items_extracted` -> `recalls_checked` -> `recall_match` -> `browser_claim_submitted` -> `run_completed`).
   - [`notice.md`](demo-completed/notice.md) — Plain-language household stop-using-it notice with the Northwind sandbox confirmation number (`NW-CLM-2026-...`), parked external CHE-US recall (`CPSC-27096`), and 2022 Honda Odyssey NHTSA recalls.
   - [`reminder.ics`](demo-completed/reminder.ics) — 14-day iCalendar follow-up event to verify remedy arrival.
   - [`claim_SANDBOX-001.png`](demo-completed/claim_SANDBOX-001.png) — Headless Chromium confirmation screenshot from the local Northwind sandbox portal.
   - [`summary.json`](demo-completed/summary.json) — Structured run outcome summary.
2. **[`demo-killed/`](demo-killed/)**: Interrupted `demo --slow` run halted mid-flight by the `STOP`-file kill switch:
   - [`trace.jsonl`](demo-killed/trace.jsonl) — Hash-chained audit log ending in `kill_switch_triggered` and `run_killed`.

## Verify & Replay

```bash
python -m recall_sentry verify traces/demo-completed
python -m recall_sentry replay traces/demo-completed
python -m recall_sentry verify traces/demo-killed
python -m recall_sentry replay traces/demo-killed
```
