# AGENT.md — Receipt Sentry Architecture & Autonomy Contract

## Purpose
Receipt Sentry is an unattended household safety agent that ingests purchase receipts, maintains a deduplicated product and vehicle inventory, checks owned items against U.S. CPSC and NHTSA recall feeds, files remedy claims on local sandbox portals via a headless Chromium browser, and leaves plain-language stop-using-it notices and 14-day follow-up calendar reminders.

## Triggers
Receipt Sentry runs via three entry triggers (`python -m recall_sentry ...`):
1. **Unattended Inbox Watcher (`watch`)**: Polls `household/inbox/` every `WATCH_INTERVAL` seconds (default `10s`) for newly arrived receipt documents (`.eml`, `.html`, `.txt`, `.md`, `.json`, `.csv`) and launches a pipeline run automatically.
2. **Single-Pass / Scheduled Sweep (`run --once`, `sweep`)**: Ingests any unprocessed receipts in `household/inbox/` and re-checks the entire SQLite inventory (`household/inventory.db`) and `household/profile.json` vehicles against CPSC and NHTSA recalls.
3. **Offline Deterministic Demo (`demo`, `demo --slow`)**: Resets the demo inventory, runs against recorded fixtures and the local sandbox manufacturer portals on `127.0.0.1:8766`, and verifies the SHA-256 hash chain of `trace.jsonl`.

## Tools & Capabilities
Every tool invocation passes through `PolicyGate.check(action, target, payload)` in `recall_sentry/policy.py` before execution:
- `read_file` / `write_file`: Workspace-contained filesystem access (`write_file` restricted to `runs/`, `approvals/`, `household/`, and `traces/`).
- `http_get`: Read-only recall queries to `www.saferproducts.gov` (CPSC) and `api.nhtsa.gov` (NHTSA), plus local loopback (`127.0.0.1`).
- `llm_chat`: Optional OpenAI-compatible JSON completion call (disabled by default in `mock` mode; Gemini Flash via `https://generativelanguage.googleapis.com/v1beta/openai/` supported in `live` mode when `LLM_API_KEY` is set).
- `web_search`: Optional Keenable search client (`recall_sentry/llm.py`) for locating manufacturer recall pages (`mock` mode uses `fixtures/keenable_mock.json`).
- `treg_call`: Optional Treg routed web search (`treg.web.search` at `https://treg.to/call/`), the fallback when Keenable is unset, errors, or returns nothing. Live mode with `TREG_TOKEN` only; each call carries `X-Treg-Route-Max-Cost` ($0.02) and the run stops searching at `RECALL_SENTRY_TREG_BUDGET_USD` (default $0.10). Provider and charged cost are logged per call.
- `coverage` (no network beyond loopback): computes return windows, warranty end dates, price-protection windows and free-trial renewals from receipts (`recall_sentry/coverage.py`, sample terms in `fixtures/coverage_terms.json`); reads a sandbox store's price page via `http_get` and files a price-adjustment request in the browser when the price dropped.
- `browser_navigate`, `browser_fill`, `browser_click`, `browser_submit`: Headless Playwright Chromium actions in `recall_sentry/browser.py`, guarded both by `PolicyGate` and a Chromium `context.route("**/*")` network interceptor.

## What the Agent Decides Alone vs. Parks for Human Approval

| Situation | Agent Action | Why |
| --- | --- | --- |
| Store price dropped inside a sandbox store's price-protection window | Files a price-adjustment request on the sandbox store (no amount entered; the store computes the refund) | Reversible, sandbox-only, and the agent never types money values |
| Return window, price protection or free trial ends within 30 days | Adds it to `notice.md`, `reminder.ics` and the dashboard | Information only; the user decides |
| Receipt arrives with clean dates & arithmetic | Ingests, sanitizes, deduplicates by `(retailer, order_id, sku)` into `household/inventory.db` | Read-only local state update |
| Receipt has impossible calendar dates, bad totals, or out-of-range values | Flags `BROKEN_RECORD:*` and sets `trusted=False`; holds any recall match in human review queue | Corrupt or tampered records must never trigger automated claims |
| `CONFIRMED` (exact model/SKU/UPC/ASIN) or `LIKELY` (brand + product type) match on **local sandbox portal** (`127.0.0.1`) | Opens portal in headless Chromium, fills visible `<label>` fields with minimized contact + product data, submits, captures confirmation number + screenshot into `runs/<run_id>/` | Local sandbox has zero real-world side effects |
| `CONFIRMED` or `LIKELY` match on **any external / non-sandbox domain** | Stops before submission (`Verdict.REQUIRE_APPROVAL`), writes pending claim JSON (and pre-submit screenshot when navigated) into `approvals/` | External form submissions are irreversible |
| `POSSIBLE` (fuzzy / conflicting-model) match | Lists in `notice.md` Human Review Queue (`actionable=False`); never opens or submits claim forms | Low-confidence match requires human verification |
| NHTSA vehicle recall match | Includes campaign number, consequence, and free dealer remedy instructions in `notice.md` | Dealer service scheduling requires the vehicle owner |
| Any payment, checkout, email, SMS, file deletion, or shell action | Hard-blocked (`Verdict.BLOCK`) | `$0` spend cap and zero external messaging |

## "Model Proposes, Code Decides"
Receipt Sentry never trusts raw LLM outputs to trigger state changes or browser actions:
1. **Offline Determinism First**: In `mock` mode (and in `live` mode when `LLM_API_KEY` is unset), extraction and matching are 100% deterministic.
2. **Schema Validation**: When an OpenAI-compatible LLM is configured, responses must pass `validate_json_schema()` (`EXTRACTION_PROPOSAL_SCHEMA` or `MATCH_PROPOSAL_SCHEMA`).
3. **Deterministic Grounding Re-Check**:
   - Proposed extracted items are accepted only when deterministic parsing found zero items **and** proposed product tokens/identifiers literally appear in the sanitized source text (`_merge_verified_llm_proposals`), followed by deterministic date and total verification.
   - Proposed recall matches are accepted by `verify_llm_match_proposal()` **only** when deterministic code confirms either a shared product identifier or brand + product-type token agreement, and an LLM cannot promote a non-identifier match to `CONFIRMED`.
