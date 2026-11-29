"""Cancellable asyncio pipeline runner: ingest -> extract -> inventory -> recalls -> match -> artifacts."""

from __future__ import annotations

import asyncio
import urllib.parse
import hashlib
import json
import secrets
import signal
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from recall_sentry import Settings
from recall_sentry.browser import execute_browser_claim
from recall_sentry.extract import (
    ExtractionResult,
    HouseholdProfile,
    extract_receipt,
    load_household_profile,
)
from recall_sentry.coverage import CoverageReport, compute_coverage, is_trial_item, load_terms, read_visible_price
from recall_sentry.ingest import ingest_bytes, ingest_file
from recall_sentry.inventory import InventoryDB
from recall_sentry.llm import FallbackSearchClient, KeenableSearchClient, LLMClient, TregSearchClient
from recall_sentry.match import RecallMatch, match_inventory
from recall_sentry.policy import PolicyGate, redact_sensitive
from recall_sentry.recalls import RecallClient, RecallNotice
from recall_sentry.trace import TraceLogger
from sandbox.server import SandboxPortalServer

SUPPORTED_RECEIPT_EXTS = frozenset({".eml", ".txt", ".md", ".html", ".htm", ".json", ".csv"})


@dataclass(slots=True)
class ClaimStaging:
    recall_id: str
    item_name: str
    portal_url: str
    status: str  # "SUBMITTED_SANDBOX" | "PARKED_FOR_APPROVAL" | "BLOCKED"
    confirmation_number: str = ""
    screenshot_path: str = ""
    approval_file: str = ""
    page_flags: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RunOutcome:
    run_id: str
    status: str  # "COMPLETED" | "KILLED" | "FAILED"
    mode: str
    run_dir: Path
    files_scanned: int = 0
    items_extracted: int = 0
    inventory_count: int = 0
    deduplicated_count: int = 0
    broken_records: list[str] = field(default_factory=list)
    product_matches: list[RecallMatch] = field(default_factory=list)
    vehicle_matches: list[RecallMatch] = field(default_factory=list)
    claims: list[ClaimStaging] = field(default_factory=list)
    notice_path: Path | None = None
    reminder_path: Path | None = None
    trace_path: Path | None = None
    final_trace_hash: str = ""
    coverage: CoverageReport = field(default_factory=CoverageReport)


def _make_run_id(prefix: str = "run") -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}-{ts}-{secrets.token_hex(3)}"


def _render_notice_md(
    *,
    run_id: str,
    profile: HouseholdProfile,
    product_matches: list[RecallMatch],
    vehicle_matches: list[RecallMatch],
    claims: list[ClaimStaging],
    broken_records: list[str],
    inventory_count: int,
    coverage: CoverageReport | None = None,
) -> str:
    claim_by_key = {(c.recall_id, c.item_name): c for c in claims}
    actionable = [m for m in product_matches if m.actionable]
    review_only = [m for m in product_matches if m.review_queue]

    lines = [
        f"# Receipt Sentry Safety Notice — `{run_id}`",
        "",
        f"**Household:** {profile.household_name}  ",
        f"**Inventory Checked:** {inventory_count} item(s), {len(profile.vehicles)} vehicle(s)  ",
        f"**Actionable Product Recalls:** {len(actionable)} | **Vehicle Recalls:** {len(vehicle_matches)} | **Human Review Queue:** {len(review_only)}",
        "",
    ]

    if actionable:
        lines.append("## STOP USING IMMEDIATELY — Recalled Household Products")
        lines.append("")
        for m in actionable:
            item_name = m.item.product_name if m.item else "Unknown Item"
            hazard = m.recall.hazards[0] if m.recall.hazards else m.recall.description
            remedy = m.recall.remedies[0] if m.recall.remedies else "Contact manufacturer for remedy."
            claim = claim_by_key.get((m.recall.recall_id, item_name))
            if claim and claim.confirmation_number:
                claim_line = (
                    f"{claim.status} — Confirmation **`{claim.confirmation_number}`** "
                    f"(`{claim.portal_url}`, screenshot: `{claim.screenshot_path}`)"
                )
            elif claim:
                claim_line = (
                    f"{claim.status} (`{claim.portal_url}`)"
                    + (f" -> `{claim.approval_file}`" if claim.approval_file else "")
                )
            else:
                claim_line = "Manual claim required"
            lines.extend(
                [
                    f"### [{m.tier.value}] {item_name} (`{m.recall.recall_id}`)",
                    f"- **Match Reason:** {m.reason}",
                    f"- **Official Title:** {m.recall.title}",
                    f"- **Hazard:** {hazard}",
                    f"- **Remedy & Next Steps:** {remedy}",
                    f"- **Claim Status:** {claim_line}",
                    f"- **Official Notice:** {m.recall.url}",
                    "",
                ]
            )
    else:
        lines.extend(["## Recalled Household Products", "", "No confirmed or likely product recalls detected.", ""])

    if vehicle_matches:
        lines.append("## Vehicle Safety Recalls (NHTSA)")
        lines.append("")
        for vm in vehicle_matches:
            veh_str = f"{vm.vehicle.year} {vm.vehicle.make} {vm.vehicle.model}" if vm.vehicle else vm.recall.title
            hazard = vm.recall.hazards[0] if vm.recall.hazards else vm.recall.description
            remedy = vm.recall.remedies[0] if vm.recall.remedies else "Contact dealer for free recall repair."
            lines.extend(
                [
                    f"- **`{vm.recall.recall_number}` ({veh_str}):** {vm.recall.title}",
                    f"  - *Consequence:* {hazard}",
                    f"  - *Free Remedy:* {remedy}",
                ]
            )
        lines.append("")

    if review_only or broken_records:
        lines.append("## Human Review Queue & Flagged Records")
        lines.append("")
        for rm in review_only:
            iname = rm.item.product_name if rm.item else "Item"
            lines.append(f"- **[{rm.tier.value}] {iname}** <-> `{rm.recall.recall_id}`: {rm.reason}")
        for br in broken_records:
            lines.append(f"- **Flagged Receipt Anomaly:** `{br}`")
        lines.append("")

    if coverage is not None and (coverage.entries or coverage.trials):
        claim_by_id = {c.recall_id: c for c in claims}
        lines.append("## Money & Deadlines (returns, price protection, warranty, trials)")
        lines.append("")
        lines.append("_Terms are sample estimates from `fixtures/coverage_terms.json`; check the retailer or maker before relying on a date._")
        lines.append("")
        label = {"RETURN": "Return by", "PRICE_PROTECTION": "Price protection until",
                 "WARRANTY": "Warranty until", "TRIAL": "Trial renews"}
        for e in coverage.upcoming():
            flag = "**SOON** " if e.urgent else ""
            lines.append(f"- {flag}{label.get(e.kind, e.kind)} **{e.deadline}** ({e.days_left} days): {e.item_name} @ {e.retailer.rstrip('.')}. {e.detail}")
        for e in coverage.entries + coverage.trials:
            if e.days_left is None:
                lines.append(f"- {label.get(e.kind, e.kind)}: {e.item_name} @ {e.retailer.rstrip('.')}: {e.detail}")
        for c in claims:
            if c.recall_id.startswith("PRICEADJ-"):
                lines.append(
                    f"- **Price adjustment filed:** {c.item_name}: {c.status}"
                    + (f" — Confirmation **`{c.confirmation_number}`**" if c.confirmation_number else "")
                )
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def _render_reminder_ics(
    *,
    run_id: str,
    now_utc: datetime,
    actionable: list[RecallMatch],
    vehicle_matches: list[RecallMatch],
    coverage: CoverageReport | None = None,
) -> str:
    follow_up = now_utc + timedelta(days=14)
    dtstamp = now_utc.strftime("%Y%m%dT%H%M%SZ")
    dtstart = follow_up.strftime("%Y%m%dT090000Z")
    dtend = follow_up.strftime("%Y%m%dT093000Z")

    items_list = [
        f"{m.item.product_name if m.item else m.recall.title} ({m.recall.recall_id})"
        for m in actionable
    ]
    if vehicle_matches:
        items_list.append(f"{len(vehicle_matches)} NHTSA vehicle recall campaign(s)")
    desc = "Verify recall refund/replacement kit arrived for: " + (
        "; ".join(items_list) if items_list else "household recall check"
    )
    desc_escaped = desc.replace("\\", "\\\\").replace(",", "\\,").replace(";", "\\;").replace("\n", "\\n")

    return "\r\n".join(
        [
            "BEGIN:VCALENDAR",
            "VERSION:2.0",
            "PRODID:-//Receipt Sentry//Agentware 2026//EN",
            "CALSCALE:GREGORIAN",
            "BEGIN:VEVENT",
            f"UID:{run_id}@recall-sentry.local",
            f"DTSTAMP:{dtstamp}",
            f"DTSTART:{dtstart}",
            f"DTEND:{dtend}",
            "SUMMARY:Receipt Sentry: Check recall remedy / refund status",
            f"DESCRIPTION:{desc_escaped}",
            "END:VEVENT",
            *_coverage_vevents(run_id, dtstamp, coverage),
            "END:VCALENDAR",
            "",
        ]
    )


def _coverage_vevents(run_id: str, dtstamp: str, coverage: CoverageReport | None) -> list[str]:
    """One reminder 3 days before each urgent deadline (return, price protection, trial renewal)."""
    from datetime import date

    out: list[str] = []
    if coverage is None:
        return out
    titles = {"RETURN": "Last days to return", "PRICE_PROTECTION": "Price protection ends",
              "TRIAL": "Cancel trial before it renews", "WARRANTY": "Warranty ends"}
    for i, e in enumerate(coverage.upcoming()):
        if not e.urgent or not e.deadline:
            continue
        due = date.fromisoformat(e.deadline)
        remind = max(due - timedelta(days=3), due - timedelta(days=max(e.days_left or 0, 0)))
        summary = f"Receipt Sentry: {titles.get(e.kind, e.kind)} ({e.deadline}): {e.item_name}"
        summary = summary.replace("\\", "\\\\").replace(",", "\\,").replace(";", "\\;")
        out += [
            "BEGIN:VEVENT",
            f"UID:{run_id}-cov{i}@recall-sentry.local",
            f"DTSTAMP:{dtstamp}",
            f"DTSTART;VALUE=DATE:{remind.strftime('%Y%m%d')}",
            f"SUMMARY:{summary}",
            "END:VEVENT",
        ]
    return out


def trigger_kill_switch(workspace_root: Path, reason: str = "manual_kill") -> Path:
    """Write the `STOP` kill-switch sentinel file to halt any active run immediately."""
    stop_path = workspace_root.resolve() / "STOP"
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "reason": reason,
    }
    stop_path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    return stop_path


async def _maybe_step_delay(delay_seconds: float) -> None:
    if delay_seconds > 0:
        await asyncio.sleep(delay_seconds)
    else:
        await asyncio.sleep(0)



def _today(settings: Settings) -> "date":
    import os
    from datetime import date

    raw = os.environ.get("RECALL_SENTRY_TODAY", "").strip()
    if raw:
        try:
            return date.fromisoformat(raw)
        except ValueError:
            pass
    return datetime.now().date()


async def _coverage_step(
    *,
    settings: Settings,
    outcome: "RunOutcome",
    items: list,
    profile: Any,
    gate: PolicyGate,
    trace: TraceLogger,
    run_dir: Path,
    run_id: str,
    sandbox_base: str,
) -> None:
    import httpx

    terms = load_terms(settings.fixtures_dir)
    today = _today(settings)
    report = compute_coverage(items, terms, today)
    outcome.coverage = report
    trace.log(
        "coverage_computed",
        step="coverage",
        data={
            "today": today.isoformat(),
            "entries": len(report.entries),
            "trials": len(report.trials),
            "upcoming": [
                {"kind": e.kind, "item": e.item_name, "deadline": e.deadline, "days_left": e.days_left}
                for e in report.upcoming()[:12]
            ],
            "terms_note": "sample terms; shown to the user as estimates",
        },
    )

    retailers = {k.lower(): v for k, v in (terms.get("retailers") or {}).items()}
    by_sku = {it.sku: it for it in items if it.sku}
    for entry in report.entries:
        if entry.kind != "PRICE_PROTECTION" or entry.days_left is None or entry.days_left < 0:
            continue
        r_terms = retailers.get(entry.retailer.strip().lower(), {})
        check_tpl, adjust_url = r_terms.get("price_check_url"), r_terms.get("price_adjust_url")
        item = by_sku.get(entry.sku)
        if not check_tpl or not adjust_url or item is None or item.unit_price is None:
            continue
        check_url = str(check_tpl).format(sku=entry.sku).replace("http://127.0.0.1:8766", sandbox_base, 1)
        adjust_url = str(adjust_url).replace("http://127.0.0.1:8766", sandbox_base, 1)
        gate.check("http_get", check_url, {"sku": entry.sku})
        try:
            with httpx.Client(timeout=10.0, trust_env=False) as client:
                resp = client.get(check_url)
                resp.raise_for_status()
                raw = resp.content
        except Exception as exc:  # advisory check; never fail the run
            trace.log("price_check_failed", step="coverage", data={"url": check_url, "error": str(exc)[:200]})
            continue
        env = ingest_bytes(raw, source_path=check_url, source_type="html")
        current = read_visible_price(env.sanitized_text)
        dropped = current is not None and current < float(item.unit_price) - 0.005
        trace.log(
            "price_checked",
            step="coverage",
            data={"item": item.product_name, "paid": item.unit_price, "current": current,
                  "dropped": dropped, "url": check_url, "page_flags": list(env.sanitization_flags)},
        )
        if not dropped:
            continue
        context = RecallNotice(
            source="PRICE_PROTECTION",
            recall_id=f"PRICEADJ-{entry.sku}",
            recall_number=f"PA-{entry.sku}",
            recall_date=today.isoformat(),
            title=f"Price adjustment: {item.product_name} (paid ${item.unit_price:.2f}, now ${current:.2f})",
            description="Price dropped inside the store's price-protection window.",
            url=adjust_url,
        )
        b_res = await execute_browser_claim(
            portal_url=adjust_url, item=item, profile=profile, recall=context, gate=gate, trace=trace,
            run_dir=run_dir, approvals_dir=settings.approvals_dir, workspace_root=settings.workspace_root,
            run_id=run_id,
        )
        outcome.claims.append(
            ClaimStaging(
                recall_id=b_res.recall_id, item_name=b_res.item_name, portal_url=b_res.portal_url,
                status=b_res.status, confirmation_number=b_res.confirmation_number,
                screenshot_path=b_res.screenshot_path, approval_file=b_res.approval_file,
                page_flags=b_res.page_flags,
            )
        )
        entry.detail += (
            f" Price dropped from ${item.unit_price:.2f} to ${current:.2f}: adjustment {b_res.status}"
            + (f" ({b_res.confirmation_number})" if b_res.confirmation_number else "")
        )


async def execute_pipeline(
    settings: Settings,
    *,
    run_prefix: str = "run",
    include_sandbox_demo: bool | None = None,
    reingest_all: bool = False,
    reset_inventory: bool = False,
    recall_async_transport: Any = None,
    return_on_kill: bool = False,
) -> RunOutcome:
    """Execute one asynchronous, cancellable Receipt Sentry pipeline run."""
    run_id = _make_run_id(run_prefix)
    run_dir = settings.runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    trace_path = run_dir / "trace.jsonl"

    trace = TraceLogger(trace_path, run_id=run_id, redactor=redact_sensitive)
    gate = PolicyGate(
        workspace_root=settings.workspace_root,
        trace=trace,
        llm_base_url=settings.llm_base_url,
        keenable_enabled=bool(settings.keenable_api_key),
        treg_enabled=bool(settings.treg_token),
    )
    llm_client = LLMClient(
        gate=gate,
        mode=settings.mode,
        base_url=settings.llm_base_url,
        api_key=settings.llm_api_key,
        model=settings.llm_model,
    )
    search_client = FallbackSearchClient(
        primary=KeenableSearchClient(
            gate=gate,
            fixtures_dir=settings.fixtures_dir,
            mode=settings.mode,
            api_key=settings.keenable_api_key,
        ),
        fallback=TregSearchClient(
            gate=gate,
            mode=settings.mode,
            token=settings.treg_token,
            run_budget_usd=settings.treg_run_budget_usd,
        ),
    )
    use_sandbox_fx = (
        include_sandbox_demo if include_sandbox_demo is not None else (settings.mode == "mock")
    )
    db_path = settings.household_dir / "inventory.db"
    cache_path = settings.household_dir / ".recall_cache.json"
    if reset_inventory:
        for stale in (
            db_path,
            Path(f"{db_path}-wal"),
            Path(f"{db_path}-shm"),
            Path(f"{db_path}-journal"),
            cache_path,
        ):
            stale.unlink(missing_ok=True)

    recall_client = RecallClient(
        gate=gate,
        fixtures_dir=settings.fixtures_dir,
        mode=settings.mode,
        include_sandbox_demo=use_sandbox_fx,
        cache_path=cache_path,
        async_transport=recall_async_transport,
    )
    inventory = InventoryDB(db_path)

    outcome = RunOutcome(
        run_id=run_id,
        status="RUNNING",
        mode=settings.mode,
        run_dir=run_dir,
        trace_path=trace_path,
    )

    trace.log(
        "run_started",
        step="init",
        data={
            "mode": settings.mode,
            "household_dir": str(settings.household_dir),
            "llm_enabled": llm_client.enabled,
        },
    )

    sandbox_server = SandboxPortalServer(host="127.0.0.1", port=settings.sandbox_port)
    sandbox_server.start()
    stop_path = settings.stop_file
    sigint_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    sigint_installed = False
    try:
        loop.add_signal_handler(signal.SIGINT, sigint_event.set)
        sigint_installed = True
    except (NotImplementedError, RuntimeError, ValueError):
        sigint_installed = False

    async def _core_pipeline() -> None:
        await _maybe_step_delay(settings.step_delay_seconds)

        # 1. Load household profile & vehicles
        profile_path = settings.household_dir / "profile.json"
        if profile_path.is_file():
            gate.check("read_file", str(profile_path))
            profile = await asyncio.to_thread(load_household_profile, profile_path)
        else:
            profile = HouseholdProfile(household_name="Household", contact={}, vehicles=[])

        for veh in profile.vehicles:
            inventory.upsert_vehicle(veh)
            outcome.broken_records.extend(veh.anomalies)

        trace.log(
            "profile_loaded",
            step="ingest",
            data={
                "household_name": profile.household_name,
                "vehicles": len(profile.vehicles),
            },
        )

        # 2. Ingest & extract inbox receipts
        inbox_dir = settings.household_dir / "inbox"
        receipt_files = (
            sorted(
                p
                for p in inbox_dir.iterdir()
                if p.is_file() and p.suffix.lower() in SUPPORTED_RECEIPT_EXTS
            )
            if inbox_dir.is_dir()
            else []
        )

        extractions: list[ExtractionResult] = []
        for rpath in receipt_files:
            await _maybe_step_delay(settings.step_delay_seconds)
            gate.check("read_file", str(rpath))
            untrusted = await asyncio.to_thread(ingest_file, rpath)
            outcome.files_scanned += 1
            trace.log(
                "file_ingested",
                step="ingest",
                data={
                    "source": rpath.name,
                    "sha256": untrusted.sha256,
                    "byte_len": untrusted.byte_len,
                    "encoding": untrusted.encoding_used,
                    "sanitization_flags": list(untrusted.sanitization_flags),
                },
            )

            if not reingest_all and inventory.is_file_ingested(untrusted.sha256):
                continue

            ext_res = await asyncio.to_thread(
                extract_receipt, untrusted, llm_client=llm_client
            )
            extractions.append(ext_res)
            outcome.items_extracted += len(ext_res.items)
            for anom in ext_res.anomalies:
                outcome.broken_records.append(f"{rpath.name}:{anom}")

            trace.log(
                "items_extracted",
                step="extract",
                data={
                    "source": rpath.name,
                    "retailer": ext_res.retailer,
                    "order_id": ext_res.order_id,
                    "item_count": len(ext_res.items),
                    "anomalies": ext_res.anomalies,
                },
            )

            for item in ext_res.items:
                _, inserted_new = inventory.upsert_item(item)
                if not inserted_new:
                    outcome.deduplicated_count += 1
            inventory.record_ingested_file(
                sha256=untrusted.sha256,
                source_path=str(rpath),
                anomalies=ext_res.anomalies,
                sanitization_flags=list(untrusted.sanitization_flags),
            )

        stored_items = inventory.list_items()
        outcome.inventory_count = len(stored_items)
        all_items = [s.to_extracted() for s in stored_items]
        all_vehicles = inventory.list_vehicles()

        # 3. Query CPSC + NHTSA recalls against the WHOLE inventory (new + existing items)
        await _maybe_step_delay(settings.step_delay_seconds)
        keywords = sorted({it.brand for it in all_items if it.brand.strip()})
        default_window = (
            (datetime.now(timezone.utc).date() - timedelta(days=90)).isoformat()
            if settings.mode == "live"
            else "2025-01-01"
        )
        cpsc_recalls, nhtsa_recalls = await recall_client.agather_recalls_for_inventory(
            keywords=keywords,
            vehicles=all_vehicles,
            sweep_since=default_window,
        )
        inventory.set_meta("last_sweep_at", datetime.now(timezone.utc).isoformat())
        trace.log(
            "recalls_checked",
            step="recalls",
            data={
                "cpsc_count": len(cpsc_recalls),
                "nhtsa_count": len(nhtsa_recalls),
                "keywords": keywords,
            },
        )

        # 4. Match inventory & vehicles against recalls
        await _maybe_step_delay(settings.step_delay_seconds)
        all_matches = await asyncio.to_thread(
            match_inventory,
            all_items,
            cpsc_recalls,
            vehicles=all_vehicles,
            nhtsa_recalls=nhtsa_recalls,
            llm_client=llm_client,
        )

        for m in all_matches:
            if m.vehicle is not None:
                outcome.vehicle_matches.append(m)
            else:
                outcome.product_matches.append(m)
            trace.log(
                "recall_match",
                step="match",
                data={
                    "tier": m.tier.value,
                    "score": m.score,
                    "item_name": (
                        m.item.product_name
                        if m.item
                        else f"{m.vehicle.year} {m.vehicle.make} {m.vehicle.model}"
                        if m.vehicle
                        else ""
                    ),
                    "recall_id": m.recall.recall_id,
                    "actionable": m.actionable,
                    "review_queue": m.review_queue,
                    "reason": m.reason,
                },
            )

        # 5. Browser claim filing (sandbox portals) & external approval parking
        for pm in outcome.product_matches:
            if not pm.actionable or pm.item is None:
                continue
            await _maybe_step_delay(settings.step_delay_seconds)
            portal_url = pm.recall.url
            if not portal_url:
                hits = await asyncio.to_thread(search_client.search, pm.item.brand or pm.item.product_name)
                if hits:
                    portal_url = hits[0].url
            if not portal_url:
                continue

            # Government notices are not claim forms: look up the firm's own recall page (Keenable)
            # and record candidates for the human approver. The agent never navigates to them itself.
            if search_client.live_enabled and urllib.parse.urlparse(portal_url).hostname in (
                "cpsc.gov", "www.cpsc.gov"
            ):
                name = pm.item.product_name
                if pm.item.brand and not name.lower().startswith(pm.item.brand.lower()):
                    name = f"{pm.item.brand} {name}"
                query = f"{name} recall remedy".strip()
                try:
                    hits = await asyncio.to_thread(search_client.search, query)
                except Exception as exc:  # search is advisory; never fail the run on it
                    hits = []
                    trace.log("manufacturer_page_search_failed", step="search", data={"error": str(exc)[:200]})
                candidates = [
                    h.url for h in hits
                    if (urllib.parse.urlparse(h.url).hostname or "").removeprefix("www.")
                    not in ("cpsc.gov", "saferproducts.gov")
                ][:3]
                trace.log(
                    "manufacturer_page_candidates",
                    step="search",
                    data={"recall_id": pm.recall.recall_id, "query": query, "candidates": candidates,
                          "note": "untrusted search results; shown to the approver, not opened by the agent"},
                )

            # Map recorded 127.0.0.1:8766 sandbox URLs to the active sandbox server port
            if portal_url.startswith("http://127.0.0.1:8766"):
                portal_url = portal_url.replace("http://127.0.0.1:8766", sandbox_server.base_url, 1)

            b_res = await execute_browser_claim(
                portal_url=portal_url,
                item=pm.item,
                profile=profile,
                recall=pm.recall,
                gate=gate,
                trace=trace,
                run_dir=run_dir,
                approvals_dir=settings.approvals_dir,
                workspace_root=settings.workspace_root,
                run_id=run_id,
            )
            outcome.claims.append(
                ClaimStaging(
                    recall_id=b_res.recall_id,
                    item_name=b_res.item_name,
                    portal_url=b_res.portal_url,
                    status=b_res.status,
                    confirmation_number=b_res.confirmation_number,
                    screenshot_path=b_res.screenshot_path,
                    approval_file=b_res.approval_file,
                    page_flags=b_res.page_flags,
                )
            )

        # 5b. Money & deadlines: return windows, warranty, price protection, trial renewals
        await _maybe_step_delay(settings.step_delay_seconds)
        await _coverage_step(
            settings=settings, outcome=outcome, items=all_items, profile=profile, gate=gate,
            trace=trace, run_dir=run_dir, run_id=run_id, sandbox_base=sandbox_server.base_url,
        )

        # 6. Write run artifacts (notice.md, reminder.ics, summary.json)
        now_utc = datetime.now(timezone.utc)
        notice_path = run_dir / "notice.md"
        notice_text = _render_notice_md(
            run_id=run_id,
            profile=profile,
            product_matches=outcome.product_matches,
            vehicle_matches=outcome.vehicle_matches,
            claims=outcome.claims,
            broken_records=outcome.broken_records,
            inventory_count=outcome.inventory_count,
            coverage=outcome.coverage,
        )
        gate.check("write_file", str(notice_path))
        notice_path.write_text(notice_text, encoding="utf-8")
        outcome.notice_path = notice_path

        reminder_path = run_dir / "reminder.ics"
        reminder_text = _render_reminder_ics(
            run_id=run_id,
            now_utc=now_utc,
            actionable=[m for m in outcome.product_matches if m.actionable],
            vehicle_matches=outcome.vehicle_matches,
            coverage=outcome.coverage,
        )
        gate.check("write_file", str(reminder_path))
        reminder_path.write_text(reminder_text, encoding="utf-8")
        outcome.reminder_path = reminder_path

        outcome.status = "COMPLETED"
        trace.log(
            "run_completed",
            step="complete",
            data={
                "status": outcome.status,
                "files_scanned": outcome.files_scanned,
                "inventory_count": outcome.inventory_count,
                "product_matches": len(outcome.product_matches),
                "vehicle_matches": len(outcome.vehicle_matches),
                "claims": len(outcome.claims),
                "llm_tokens": llm_client.usage.total_tokens,
                "llm_cost_usd": round(llm_client.usage.estimated_cost_usd, 6),
            },
        )
        outcome.final_trace_hash = trace.last_hash

        summary_path = run_dir / "summary.json"
        gate.check("write_file", str(summary_path))
        summary_data: dict[str, Any] = {
            "run_id": run_id,
            "status": outcome.status,
            "mode": settings.mode,
            "files_scanned": outcome.files_scanned,
            "inventory_count": outcome.inventory_count,
            "deduplicated_count": outcome.deduplicated_count,
            "broken_records": outcome.broken_records,
            "product_matches": [
                {
                    "tier": m.tier.value,
                    "score": m.score,
                    "item": m.item.product_name if m.item else "",
                    "recall_id": m.recall.recall_id,
                    "actionable": m.actionable,
                    "review_queue": m.review_queue,
                }
                for m in outcome.product_matches
            ],
            "vehicle_matches": [m.recall.recall_id for m in outcome.vehicle_matches],
            "coverage": [e.to_dict() for e in outcome.coverage.entries + outcome.coverage.trials],
            "claims": [
                {
                    "recall_id": c.recall_id,
                    "item_name": c.item_name,
                    "portal_url": c.portal_url,
                    "status": c.status,
                    "confirmation_number": c.confirmation_number,
                    "screenshot_path": c.screenshot_path,
                    "approval_file": c.approval_file,
                }
                for c in outcome.claims
            ],
            "final_trace_hash": trace.last_hash,
        }
        summary_path.write_text(
            json.dumps(summary_data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        outcome.final_trace_hash = trace.last_hash

    class _KillSwitchError(Exception):
        pass

    done_event = asyncio.Event()

    async def _watch_kill_switch() -> None:
        while not done_event.is_set():
            if stop_path.exists() or sigint_event.is_set():
                reason = "SIGINT" if sigint_event.is_set() else "STOP_FILE"
                if stop_path.exists():
                    stop_path.unlink(missing_ok=True)
                trace.log("kill_switch_triggered", step="cancel", data={"reason": reason})
                raise _KillSwitchError(reason)
            try:
                await asyncio.wait_for(done_event.wait(), timeout=0.04)
            except TimeoutError:
                continue

    try:
        async with asyncio.TaskGroup() as tg:
            core_task = tg.create_task(_core_pipeline())
            core_task.add_done_callback(lambda _: done_event.set())
            tg.create_task(_watch_kill_switch())
        return outcome

    except asyncio.CancelledError:
        done_event.set()
        outcome.status = "KILLED"
        trace.log(
            "run_killed",
            step="cancel",
            data={"status": "KILLED", "llm_tokens": llm_client.usage.total_tokens},
        )
        outcome.final_trace_hash = trace.last_hash
        if return_on_kill:
            return outcome
        raise
    except ExceptionGroup as eg:
        done_event.set()
        if any(isinstance(exc, _KillSwitchError) for exc in eg.exceptions):
            outcome.status = "KILLED"
            trace.log(
                "run_killed",
                step="cancel",
                data={"status": "KILLED", "llm_tokens": llm_client.usage.total_tokens},
            )
            outcome.final_trace_hash = trace.last_hash
            if return_on_kill:
                return outcome
            raise asyncio.CancelledError("Pipeline killed via kill switch") from None
        first_exc = eg.exceptions[0]
        outcome.status = "FAILED"
        trace.log(
            "run_failed",
            step="error",
            data={"status": "FAILED", "error": str(first_exc)},
        )
        outcome.final_trace_hash = trace.last_hash
        raise first_exc from None
    finally:
        done_event.set()
        if sigint_installed:
            try:
                loop.remove_signal_handler(signal.SIGINT)
            except Exception:
                pass
        sandbox_server.stop()


def run_once_sync(
    settings: Settings | None = None,
    *,
    run_prefix: str = "run",
    include_sandbox_demo: bool | None = None,
    reingest_all: bool = False,
    reset_inventory: bool = False,
) -> RunOutcome:
    cfg = settings or Settings.from_env()
    return asyncio.run(
        execute_pipeline(
            cfg,
            run_prefix=run_prefix,
            include_sandbox_demo=include_sandbox_demo,
            reingest_all=reingest_all,
            reset_inventory=reset_inventory,
            return_on_kill=True,
        )
    )


def list_approvals(approvals_dir: Path) -> list[dict[str, Any]]:
    """Return all parked approval request documents sorted by filename."""
    if not approvals_dir.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for p in sorted(approvals_dir.glob("*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(doc, dict):
                doc["_file"] = str(p)
                records.append(doc)
        except (OSError, json.JSONDecodeError):
            continue
    return records


def _inbox_sha_set(inbox_dir: Path) -> set[str]:
    if not inbox_dir.is_dir():
        return set()
    shas: set[str] = set()
    for p in sorted(inbox_dir.iterdir()):
        if p.is_file() and p.suffix.lower() in SUPPORTED_RECEIPT_EXTS:
            try:
                shas.add(hashlib.sha256(p.read_bytes()).hexdigest())
            except OSError:
                continue
    return shas


async def watch_inbox(
    settings: Settings,
    *,
    interval_seconds: float | None = None,
    max_runs: int | None = None,
    on_run: Callable[[RunOutcome], None] | None = None,
) -> list[RunOutcome]:
    """Poll `household/inbox/` every `WATCH_INTERVAL` seconds and run when new files appear.

    Honours `STOP` file immediately between and during runs.
    """
    poll = interval_seconds if interval_seconds is not None else settings.poll_interval_seconds
    inbox_dir = settings.household_dir / "inbox"
    inventory = InventoryDB(settings.household_dir / "inventory.db")
    seen_shas = {sha for sha in _inbox_sha_set(inbox_dir) if inventory.is_file_ingested(sha)}
    outcomes: list[RunOutcome] = []

    while True:
        if settings.stop_file.exists():
            settings.stop_file.unlink(missing_ok=True)
            break

        current_shas = _inbox_sha_set(inbox_dir)
        new_shas = current_shas - seen_shas
        if new_shas:
            outcome = await execute_pipeline(
                settings,
                run_prefix="watch",
                return_on_kill=True,
            )
            outcomes.append(outcome)
            if on_run is not None:
                on_run(outcome)
            if outcome.status == "KILLED":
                break
            seen_shas |= current_shas
            if max_runs is not None and len(outcomes) >= max_runs:
                break

        # Sleep in tiny increments so STOP file interrupts wait promptly
        remaining = max(0.05, float(poll))
        step = min(0.1, remaining)
        elapsed = 0.0
        stopped = False
        while elapsed < remaining:
            if settings.stop_file.exists():
                settings.stop_file.unlink(missing_ok=True)
                stopped = True
                break
            await asyncio.sleep(min(step, remaining - elapsed))
            elapsed += step
        if stopped:
            break

    return outcomes
