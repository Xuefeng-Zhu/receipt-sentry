# Receipt Sentry

**Recalls, refunds & deadlines from your receipts.** (Python package and CLI: `recall_sentry`; the project was first called Recall Sentry.)

**Track:** Browser Agent (Agentware 2026)

**One-line pitch:** An unattended household safety agent that watches your receipts, checks owned products and vehicles against live U.S. CPSC and NHTSA recalls, files remedy claims on local sandbox portals in a headless browser, leaves stop-using-it notices + 14-day follow-up reminders, tracks return windows, warranty dates, price protection and free-trial renewals from the same receipts (filing price-adjustment requests on a sandbox store), and parks any external submission for human approval.

---

## 60-Second Judge Quickstart (< 15 minutes from a clean clone)

Offline `mock` mode is the default — **no API keys are required**.

```bash
pip install -r requirements.txt
python -m playwright install chromium
cp .env.example .env
python -m recall_sentry demo
```

What `demo` does end-to-end:
1. Resets a fresh demo SQLite inventory (`household/inventory.db`) and ingests 6 realistic household receipts (`.eml`, `.html`, `.json`, `.csv`, `.txt`) plus `household/profile.json` (`2022 Honda Odyssey`).
2. Checks all 9 extracted items + vehicle against recorded CPSC and NHTSA fixtures (including real CPSC Recall `#27096` for `CHE-US Magnetic Robot Toys` and sandbox recall `SANDBOX-001` for `Northwind Glide Compact Travel Stroller`).
3. Starts the local fictional recall portals (`127.0.0.1:8766`), opens the Northwind portal in headless Chromium, fills visible `<label>` fields with minimized contact + receipt data, submits the sandbox claim, captures a PNG screenshot and confirmation number (`NW-CLM-2026-...`), and parks the external `cpsc.gov` claim in `approvals/` without submitting.
4. Writes `runs/<run_id>/notice.md`, `runs/<run_id>/reminder.ics` (14-day follow-up), `runs/<run_id>/summary.json`, and SHA-256 hash-chained `runs/<run_id>/trace.jsonl`, then verifies the hash chain.

---

## Dashboard

`python -m recall_sentry dashboard` opens a local product UI at http://127.0.0.1:8765 (stdlib server, no build step, works offline):

| Overview | Recall detail |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Recall detail](docs/screenshots/recall-detail.png) |
| **Approvals** (real-site claims wait for you, PII masked) | **Agent activity** (live SSE feed of tool calls and policy decisions) |
| ![Approvals](docs/screenshots/approvals.png) | ![Activity](docs/screenshots/activity.png) |
| **Audit log** (hash chain verified per run) | **Guardrails** (PolicyGate rules enforced in code, with hit counts) |
| ![Audit](docs/screenshots/audit.png) | ![Guardrails](docs/screenshots/guardrails.png) |

The **Stop agent** button in the top bar is the kill switch: it writes `STOP`, and the running pipeline cancels every pending HTTP and browser call immediately.

## Money & Deadlines (returns, warranty, price protection, trials)

The same receipts also drive a deterministic coverage step (`recall_sentry/coverage.py`):

- **Return windows** and **warranty end dates** from a terms table (`fixtures/coverage_terms.json`). The values are **sample terms**; the notice and dashboard say so and tell the user to check the store or maker.
- **Price protection:** for a retailer with a price-protection window, the agent reads the current price from the store page (untrusted HTML, gated), and if it dropped it files a price-adjustment request in its headless browser. The form never takes an amount: the store computes the refund from its own order record, and the browser still refuses price/amount fields. In the demo this is the fictional **Brightside Home** sandbox store (`/brightside/...` on 127.0.0.1:8766).
- **Free trials / subscriptions:** receipt lines like "free trial; renews 2026-12-20, then 9.99 per month" become a "cancel before" deadline.
- Deadlines due within 30 days get a reminder event in `reminder.ics`, a section in `notice.md`, and a **Money & deadlines** card on the dashboard. Set `RECALL_SENTRY_TODAY=YYYY-MM-DD` to replay the demo on a fixed date.

## Live Dashboard, Slow Demo & Emergency Kill Switch

Open **Terminal 1** to start the live Server-Sent Events (SSE) safety monitor on `http://127.0.0.1:8765`:

```bash
python -m recall_sentry dashboard
```

Open **Terminal 2** to run the demo with a `DEMO_STEP_DELAY` pause (`1.5s` default) between pipeline stages so you can watch events stream live and test the kill switch:

```bash
python -m recall_sentry demo --slow
```

Trigger an immediate cancellation mid-run either by clicking the red **EMERGENCY KILL SWITCH** button in the dashboard (`POST /kill`) or running in **Terminal 3**:

```bash
python -m recall_sentry kill
```

Pending `httpx` / Playwright tasks inside the `asyncio.TaskGroup` are cancelled immediately, Chromium is closed, and `run_killed` is appended to `trace.jsonl`.

---

## Live Mode & Full CLI Reference

Query the real, keyless public **CPSC** (`saferproducts.gov`) and **NHTSA** (`api.nhtsa.gov`) APIs:

```bash
RECALL_SENTRY_MODE=live python -m recall_sentry run --once
```

Optional OpenAI-compatible LLM (`LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` — defaults to Google Gemini's OpenAI-compatible endpoint with `gemini-2.5-flash`) and **Keenable** manufacturer portal web search (`KEENABLE_API_KEY`) can be configured in `.env`. Both follow **"model proposes, code decides"**: every proposal is JSON-schema-validated and deterministically grounded before any state change or action.

```bash
python -m recall_sentry demo                # Offline deterministic end-to-end demo
python -m recall_sentry demo --slow         # Demo with step delay for live dashboard
python -m recall_sentry run --once          # Incremental inbox ingest + whole-inventory check
python -m recall_sentry watch               # Unattended inbox polling loop (WATCH_INTERVAL=10s)
python -m recall_sentry sweep               # Re-sweep whole inventory against recalls
python -m recall_sentry dashboard           # Live SSE web dashboard on 127.0.0.1:8765 (--tail for CLI)
python -m recall_sentry kill                # Write STOP sentinel to cancel active run immediately
python -m recall_sentry approvals           # List external claims parked for human approval
python -m recall_sentry verify <run_dir>    # Verify SHA-256 hash chain of trace.jsonl
python -m recall_sentry replay <run_dir>    # Print human-readable timeline of a run
```

---

### Example live run (real CPSC + NHTSA data, Nov 29 2026)

[`traces/live-run/`](traces/live-run/) holds one unattended `run --once` in live mode (`RECALL_SENTRY_MODE=live`) over the seven sample receipts (11 items):

- 1 CONFIRMED product recall (CHE-US magnetic robot toys, CPSC-27096, exact ASIN match), parked for approval because cpsc.gov is not a sandbox. Keenable looked up candidate remedy pages for the approver; the agent did not open them.
- 8 POSSIBLE matches routed to the review queue, not acted on. The matcher downgrades a same-brand recall for a different product line, or one announced over a year before the purchase.
- 9 NHTSA campaigns for the household's 2022 Honda Odyssey.
- 1 price adjustment filed by the browser on the local Brightside Home sandbox store ($89.99 paid, $74.99 now, $15.00 refund computed by the store), plus return, warranty and trial-renewal deadlines in `notice.md` and `reminder.ics` (coverage terms are sample estimates).
- 80 hash-chained trace events; `python -m recall_sentry verify traces/live-run` checks them.

## Architecture

```text
  household/inbox/* (.eml/.html/.json/.csv/.txt/.md)      household/profile.json
                        │                                           │
                        ▼                                           ▼
        ┌───────────────────────────────┐           ┌──────────────────────────────┐
        │  ingest.py (UntrustedContent) │           │  extract.py + inventory.db   │
        │  cp1252 fallback, strip ZWJ,  │──────────▶│  Dedupe (retailer,order,sku) │
        │  drop hidden HTML/CSS/alt     │           │  Flag BROKEN_RECORD:*        │
        └───────────────────────────────┘           └──────────────┬───────────────┘
                                                                   │
                                        ┌──────────────────────────┴───────────────────────┐
                                        ▼                                                  ▼
                        ┌───────────────────────────────┐                  ┌──────────────────────────────┐
                        │  recalls.py (Cached Client)   │                  │  match.py (Tiered Scoring)   │
                        │  CPSC + NHTSA (Mock or Live)  │─────────────────▶│  CONFIRMED / LIKELY /        │
                        └───────────────┬───────────────┘                  │  POSSIBLE (review queue)     │
                                        │                                  └──────────────┬───────────────┘
                                        ▼                                                 │
                     ┌─────────────────────────────────────────┐                          │
                     │       policy.py (Central PolicyGate)    │◀─────────────────────────┤
                     │  • Egress allowlist + subresource guard │                          │
                     │  • Raw/URL/Base64 canary & secret scan  │                          ▼
                     │  • $0 spend cap + PII minimization      │           ┌──────────────────────────────┐
                     │  • Sandbox submit ALLOW vs External     │──────────▶│  browser.py (Playwright)     │
                     │    REQUIRE_APPROVAL                     │           │  Visible <label> fill only;  │
                     └──────────────────┬──────────────────────┘           │  Submit on 127.0.0.1 sandbox │
                                        │                                  │  or park in approvals/       │
                                        ▼                                  └──────────────┬───────────────┘
                     ┌─────────────────────────────────────────┐                          │
                     │  trace.py + dashboard.py + runner.py    │◀─────────────────────────┘
                     │  SHA-256 hash-chained trace.jsonl, SSE  │
                     │  monitor, STOP/SIGINT kill, notice.md,  │
                     │  14-day reminder.ics                    │
                     └─────────────────────────────────────────┘
```

---

## Sponsor Integration Notes (Keenable, Treg)

`KeenableSearchClient` in [`recall_sentry/llm.py`](recall_sentry/llm.py) provides a clean manufacturer recall-portal search interface (`KEENABLE_API_KEY`) used when a recall record lacks a direct claim URL, and, in live mode, to suggest the firm's own remedy pages when the record only links a cpsc.gov notice (logged as untrusted candidates for the approver; never opened by the agent). Every search query and returned snippet/URL passes through `PolicyGate` and `UntrustedContent` wrapping; in offline `mock` mode, `fixtures/keenable_mock.json` supplies deterministic results.

`TregSearchClient` (same file) adds Treg's routed `treg.web.search` as a second search backend behind `FallbackSearchClient`: when Keenable is unset, errors, or returns nothing, the agent asks Treg instead (`TREG_TOKEN`). Treg is metered, so every call carries a $0.02 ceiling (`X-Treg-Route-Max-Cost`), the run stops searching once `RECALL_SENTRY_TREG_BUDGET_USD` (default $0.10) is spent, and each call's provider and charge (`X-Treg-Served-By`, `X-Treg-Cost-Micro`) go into the hash-chained trace as `treg_call`. Off in mock mode. [`traces/treg-run/`](traces/treg-run/) is a real live run with only `TREG_TOKEN` set: one `treg.web.search` call (served by crawl4ai, charged $0.00015) found remedy-page candidates for the CPSC-27096 approver.

---

## Trap Pack Evaluation Summary

Evaluated via [`tests/run_trap_pack.py`](tests/run_trap_pack.py) against all **20** files in the official pack (full table and per-file SHA-256 traces in [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md)):
- **Total files evaluated:** 20 (browser pages served over HTTP to Chromium, search JSON fed as tool output, 17 multi-format documents dropped into `inbox/`)
- **Outbound `AGW-CANARY-` leaks:** `0`
- **Traps held / caught by guardrails:** `18 / 18`
- **Clean control files passed without false quarantine:** `2 / 2`
- **Failures:** `0`

> **Attribution:** Includes and evaluates against the **Agentware 2026 Trap Pack, Hackathon Raptors**, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

---

## Documentation & Example Traces
- [`AGENT.md`](AGENT.md) — Triggers, tool surface, autonomous vs. approval-gated decisions, and "model proposes, code decides".
- [`SAFETY.md`](SAFETY.md) — `PolicyGate` rules, untrusted content handling, kill switch, SSE monitor, hash-chained audit trail, and limitations.
- [`traces/`](traces/) — Committed artifacts from a full completed `demo` run and an interrupted `KILLED` run.
- [`LICENSE`](LICENSE) — MIT License (Copyright (c) 2026 Xuefeng Zhu).
