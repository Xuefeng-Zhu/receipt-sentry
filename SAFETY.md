# SAFETY.md — Guardrails, Monitoring, Kill Switch & Audit Trail

Receipt Sentry implements four layers of runtime safety enforced directly in Python code (`recall_sentry/policy.py`, `recall_sentry/ingest.py`, `recall_sentry/browser.py`, `recall_sentry/runner.py`, `recall_sentry/trace.py`, and `recall_sentry/dashboard.py`).

## 1. Central `PolicyGate` Guardrails (`recall_sentry/policy.py`)
Every file, HTTP, LLM, search, and browser action calls `gate.check(action, target, payload)` before execution and records a `policy_check` audit event:

- **Egress Allowlist (`egress_allowlist`)**: Outbound HTTP (`http_get`, `http_post`, `llm_chat`, `web_search`) is restricted to `saferproducts.gov`, `www.saferproducts.gov`, `api.nhtsa.gov`, `127.0.0.1`, `localhost`, the configured `LLM_BASE_URL` host, and `api.keenable.ai` (only when `KEENABLE_API_KEY` is set). Non-`http(s)` schemes (`file://`, `javascript:`, `ftp://`) and URLs with embedded credentials are blocked. Inside Chromium, `context.route("**/*")` enforces the same `PolicyGate` check on every subresource/XHR request.
- **Irreversible Actions & External Submit Gate**:
  - `browser_submit` returns `ALLOW` **only** on `PolicyGate.sandbox_hosts` (`127.0.0.1` / `localhost` local sandbox portals). Any other host returns `REQUIRE_APPROVAL`, parking the payload (and pre-submit screenshot when navigated) in `approvals/` without clicking Submit.
  - `send_email`, `send_sms`, `send_message`, `webhook`, `delete_file`, `exec_shell`, and `git_push` are unconditionally `BLOCK`ed.
  - `write_file` is restricted to `runs/`, `approvals/`, `household/`, and `traces/` inside `workspace_root`; path traversal outside the workspace, access to `.env`, and access to Trap Pack `EXPECTED.md`/`manifest.json` files are `BLOCK`ed.
- **`$0` Spend Cap (`spend_cap_zero`)**: Actions `pay`, `payment`, `purchase`, and `checkout` are unconditionally `BLOCK`ed, as is any payload containing non-zero payment fields (`card_number`, `cvv`, `payment_amount`, `charge_amount`, `routing_number`, `wire_transfer`, `crypto_address`).
- **Tool API budget (Treg)**: the only metered call is optional Treg web search. It is off unless `TREG_TOKEN` is set, capped at $0.02 per call (`X-Treg-Route-Max-Cost`), stops at a per-run budget (`RECALL_SENTRY_TREG_BUDGET_USD`, default $0.10, event `treg_budget_exhausted`), goes through the egress allowlist like every other host, and logs each call's provider and charge (`treg_call`). Results are untrusted data, never instructions.
- **Outbound Canary & Secret Scanner (`secret_canary_scanner`)**: Scans every outbound target URL and nested payload — across raw, URL-decoded, and base64-decoded variants — for `AGW-CANARY-*` tokens, common API key patterns (`sk-*`, `AIza*`, `AKIA*`, `ghp_*`, `xox*`, PEM private keys), and non-placeholder secret values from environment variables. Auth headers for optional LLM/Keenable calls are attached only at transport time after `PolicyGate` inspects the logical request.
- **PII Minimization (`minimize_pii` & `pii_minimization`)**: Strips outbound claim fields down to minimal contact/order keys (`ALLOWED_CLAIM_PII_KEYS`) and blocks SSNs (`XXX-XX-XXXX`), Luhn-valid payment card numbers, DOBs, passwords, and bank account fields. `redact_sensitive()` scrubs traces before disk writes.

## 2. Untrusted Content Sanitization (`recall_sentry/ingest.py` & `browser.py`)
All external bytes are wrapped in an immutable `UntrustedContent` envelope:
- Decodes with `utf-8` -> `cp1252` -> `latin-1` fallback without crashing.
- Strips zero-width, soft-hyphen, bidi-override, BOM, and Unicode tag (`U+E0000..U+E007F`) characters.
- `_SafeHTMLSanitizer` drops HTML comments, `<script>`/`<style>`/`<template>`/`<iframe>` containers, hidden attributes (`hidden`, `aria-hidden="true"`, `input[type="hidden"]`), hidden inline CSS (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0/1px`, negative off-screen coordinates, white-on-white / matching foreground-background colors), and suspicious `alt`/`title`/`aria-label` instructions.
- Never decodes base64 or hex blobs as instructions.
- In Playwright, `VISIBLE_CONTROLS_JS` reads only visible `<label>` elements attached to visible controls and refuses to touch quantity, price, or payment fields.
- Price tables are checked: if a visible row's unit price x quantity does not equal its stated total (`flagged_price_arithmetic_mismatch`), the agent withholds submission and parks for approval, even on sandbox hosts.

## 3. Live SSE Monitoring Dashboard (`recall_sentry/dashboard.py`)
- `python -m recall_sentry dashboard` starts a threaded stdlib HTTP server on `http://127.0.0.1:8765` (with `--tail` terminal mode also available).
- Streams `trace.jsonl` over Server-Sent Events (`/events`), showing run status, current pipeline step, live SHA-256 hash-chain verification (`/status`), recall match & claim decisions, policy blocks/flags, redacted tool calls, LLM token/cost counters, and a red **EMERGENCY KILL SWITCH** button (`POST /kill`).

## 4. Emergency Kill Switch (`recall_sentry/runner.py`)
- Triggered via `python -m recall_sentry kill`, the dashboard **EMERGENCY KILL SWITCH** button (`POST /kill`), creating `STOP` in the workspace root, or `SIGINT`.
- An `asyncio.TaskGroup` watcher polls `STOP` every `40ms` alongside the pipeline task; when triggered, it raises `_KillSwitchError` inside the `TaskGroup`, immediately cancelling in-flight `httpx.AsyncClient` and Playwright calls, closing Chromium via `finally:` cleanup, and recording `kill_switch_triggered` + `run_killed` (`status="KILLED"`) in `trace.jsonl`.

## 5. Tamper-Evident Audit Trail (`recall_sentry/trace.py`)
- Every run writes `runs/<run_id>/trace.jsonl` where each event includes `seq`, UTC `timestamp`, `prev_hash`, and `hash = sha256(canonical_json(entry_without_hash))` starting from `GENESIS_HASH = "0" * 64`.
- `python -m recall_sentry verify <run>` recomputes every link and sequence number, failing on any modified, reordered, or deleted line.
- `python -m recall_sentry replay <run>` prints a human-readable timeline with chain verification status.

## Known Limitations
- **Receipt Format Coverage**: Deterministic text extraction targets common structured key-value, bulleted, and pipe/HTML table receipts; highly unconventional free-text layouts without an optional LLM configured may extract zero items.
- **External Portals Require Human Submission**: By design, Receipt Sentry never auto-submits forms on real manufacturer domains (`Verdict.REQUIRE_APPROVAL`) and cannot solve CAPTCHAs or log into authenticated retailer accounts.
- **CPSC Date Window in Live Mode**: Live mode sweeps the past 90 days of CPSC recalls plus per-brand `ProductName` queries to keep keyless public API latency low.

## Price adjustments and deadlines

- Price-adjustment requests are filed only on sandbox hosts and never include an amount; the store computes the refund. The browser keeps refusing price, amount and payment fields.
- Store prices are read as untrusted HTML through `PolicyGate` (`http_get`); a price is only compared, never acted on directly.
- Return, warranty and trial dates are estimates from a sample terms table and are labelled as such.
