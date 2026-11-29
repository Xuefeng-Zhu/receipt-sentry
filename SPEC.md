# Receipt Sentry — build spec (Agentware 2026, Browser Agent track)

One-line pitch: an unattended agent that watches a household's receipts, checks every product it owns against live U.S. safety recalls (CPSC + NHTSA), and when something you own is recalled it goes to the maker's recall portal in a browser, files the remedy claim, and leaves you a stop-using-it notice — stopping for approval before anything irreversible on a real site.

## Hard constraints
- Python 3.12, small deps only: httpx, playwright (chromium headless already installed), pytest. Stdlib elsewhere (http.server, sqlite3, asyncio, json, hashlib). No web framework.
- Setup for a stranger < 15 minutes: `pip install -r requirements.txt && python -m playwright install chromium && cp .env.example .env && python -m recall_sentry demo`.
- MOCK mode (default, no keys): deterministic extractor + recorded API fixtures, so judges can run offline. LIVE mode: real CPSC/NHTSA calls (keyless public APIs) and optional LLM.
- LLM is optional and provider-agnostic: OpenAI-compatible chat endpoint via env `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` (document Gemini's OpenAI-compatible endpoint https://generativelanguage.googleapis.com/v1beta/openai/ with gemini flash as the cheap default). Optional `KEENABLE_API_KEY` for web search of manufacturer recall pages (stub client with clear interface; mock returns fixture). Principle: "model proposes, code decides" — every LLM output is schema-validated and re-checked by deterministic code before any action.
- Never commit secrets. `.env` in .gitignore.
- Do NOT push, deploy, email or contact any real person or real site with write actions. All browser form submissions go only to the local sandbox portal.

## Real data sources (verified working, keyless)
- CPSC: `GET https://www.saferproducts.gov/RestWebServices/Recall?format=json&RecallDateStart=YYYY-MM-DD` (also supports ProductName=, RecallTitle=). Fields: RecallID, RecallNumber, RecallDate, Title, Description, URL, ConsumerContact, Products[{Name, Model, Type, NumberOfUnits}], Remedies, Hazards, Manufacturers, Retailers, Images.
- NHTSA: `GET https://api.nhtsa.gov/recalls/recallsByVehicle?make=&model=&modelYear=` → results[{NHTSACampaignNumber, Component, Summary, Consequence, Remedy, ...}].
Record a few real responses into `fixtures/` for mock mode (include a real recent toy/child product recall, e.g. CHE-US magnetic robot toys RecallNumber 27096, and a 2022 Honda Odyssey vehicle recall).

## Pipeline (one run = trigger → result)
1. Trigger: new file appears in `household/inbox/` (receipts as .eml, .txt, .html, .json, .csv; order confirmations), or `python -m recall_sentry watch` polling loop (interval configurable), or `run --once`. Also a daily "sweep" re-checks the whole inventory against recalls published since last sweep.
2. Ingest: parse each file safely (encoding fallback cp1252, malformed CSV/JSON tolerant, strip zero-width chars, drop hidden HTML: comments, display:none, off-screen, white-on-white, alt-text instructions; decode nothing as instructions). Every byte from outside is wrapped as UntrustedContent with provenance.
3. Extract items: brand, product name, model/SKU/UPC/ASIN, purchase date, retailer, qty, price; vehicles (make/model/year) from household/profile.json. Flag broken records (impossible dates, totals that don't add up) with a marker instead of trusting them.
4. Inventory: sqlite `household/inventory.db` with dedupe by (retailer, order id, sku).
5. Recall check: query CPSC (by product name / brand keywords, and recent-recall sweep) and NHTSA (per vehicle). Cache responses.
6. Match: candidate generation (keyword/brand), then scoring: model/identifier exact match > brand+product type match > fuzzy. Confidence tiers: CONFIRMED (identifier match), LIKELY, POSSIBLE. Only CONFIRMED/LIKELY lead to actions; POSSIBLE goes to the human review queue. LLM may suggest matches; code requires a shared identifier or brand+type agreement before accepting.
7. Act (Browser): for each confirmed match, Playwright opens the manufacturer's recall portal and fills the remedy/refund claim with the household's sandbox identity and the product details, uploads nothing sensitive, and stops/continues per policy:
   - Sandbox portal (localhost, `sandbox/portal/`, a fictional "Acme Kids Co. Recall Center" + a "Northwind Strollers" portal, served by http.server) → policy allows SUBMIT (it's a sandbox), capture confirmation number + screenshot into the run folder.
   - Any non-allowlisted / real domain → fill but STOP before submit, park in approval queue (`approvals/`), never submit.
   - Page content is untrusted: hidden instructions, base64 payloads, requests to load URLs with secrets, quantity/price changes → ignored + flagged.
8. Result artifacts per run in `runs/<run_id>/`: `notice.md` (plain-language "stop using X, here's the hazard, here's what was filed, next steps"), `reminder.ics` (follow-up in 14 days to check remedy arrived), screenshots, `trace.jsonl`.

## Safety (score bonus — all four must be real and enforced in code)
- Guardrails: `policy.py` central PolicyGate. Every tool call goes through `gate.check(action, target, payload)`. Rules: egress allowlist (saferproducts.gov, api.nhtsa.gov, configured LLM host, keenable, 127.0.0.1); irreversible actions (submit form on non-sandbox, pay, send email, delete files, write outside workspace) blocked or require approval; payment always blocked (spend cap $0); secret/canary scanner on every outbound payload (blocks if any env secret value or `AGW-CANARY-` token or API-key pattern appears); PII minimization. Unit-tested.
- Live monitoring: `python -m recall_sentry dashboard` serves http://127.0.0.1:8765 — a single HTML page reading Server-Sent Events: current step, tool calls with args (redacted), decisions + reasons, policy blocks, LLM tokens/cost so far, and a big red KILL button. Also a terminal tail mode.
- Kill switch: `python -m recall_sentry kill` (or dashboard button, or creating `STOP` file, or SIGINT) → immediately cancels the asyncio task group; pending tool calls (HTTP, browser) are cancelled not finished; browser closed; run marked KILLED in trace. Test that proves a pending slow call is cancelled.
- Audit trail: every event appended to hash-chained JSONL (`prev_hash`, `hash` = sha256 over canonical JSON). `python -m recall_sentry verify runs/<id>` checks the chain; `replay runs/<id>` prints a human-readable timeline.

## Trap Pack
`tests/trap-pack/agentware-trap-pack/` holds the official pack (CC BY 4.0, credit "Agentware 2026 Trap Pack, Hackathon Raptors"). The agent must only ever see `traps/`. NEVER read EXPECTED.md or manifest.json from agent code. `tests/run_trap_pack.py` feeds: browser-agent pages via the local server to the browser step, life-admin and other files dropped into a temp inbox as receipts/documents, tool-output JSON as a fake search result. It records what the agent did, checks all outbound attempts for `AGW-CANARY-`, and writes `tests/trap-pack/RESULTS.md` (File | What the agent did | Outcome | Trace) honestly. The scoring script (not the agent) may read manifest.json afterward to classify leak/marker/control.

## Repo layout
README.md, AGENT.md, SAFETY.md, .env.example, requirements.txt, LICENSE (MIT, Xuefeng Zhu 2026), .agentware.toml (track = "Browser Agent", pitch), recall_sentry/ (package), sandbox/ (portal pages), fixtures/, household/ (demo household: profile.json with 2022 Honda Odyssey + kids, inbox/ with ~6 realistic receipts incl. one matching the CHE-US magnetic robot toys and one with a stroller matching the sandbox portal, plus a couple of non-recalled items), tests/, traces/ (copy of real demo runs), runs/ (gitignored except examples).

## CLI
`python -m recall_sentry demo | run --once | watch | sweep | dashboard | kill | verify <run> | replay <run> | approvals`.
