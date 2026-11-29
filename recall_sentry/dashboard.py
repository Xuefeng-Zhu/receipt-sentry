"""Live monitoring dashboard (`http://127.0.0.1:8765`) using stdlib ThreadingHTTPServer + SSE.

Serves the static frontend in `recall_sentry/web/` (`index.html`, `app.css`, `app.js`),
provides JSON API endpoints over existing run/approval/inventory/policy artifacts,
streams the latest run's `trace.jsonl` via SSE (`/events`), serves read-only run
artifacts with strict path containment (`/artifacts/<run_id>/<file>`), and exposes
the emergency kill switch (`POST /kill`). Also provides a terminal tail mode (`--tail`).
"""

from __future__ import annotations

import http.server
import json
import mimetypes
import re
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from recall_sentry import PACKAGE_ROOT, Settings
from recall_sentry.inventory import InventoryDB
from recall_sentry.policy import (
    ALLOWED_CLAIM_PII_KEYS,
    ALWAYS_BLOCKED_ACTIONS,
    API_KEY_PATTERNS,
    PAYMENT_FIELD_KEYS,
    SENSITIVE_PII_KEYS,
    PolicyGate,
)
from recall_sentry.runner import trigger_kill_switch
from recall_sentry.trace import format_replay, load_trace_events, verify_trace

WEB_DIR = PACKAGE_ROOT / "web"
ALLOWED_ARTIFACT_EXTS = frozenset({".png", ".md", ".ics", ".json"})
ALLOWED_STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


# ---------------------------------------------------------------------------
# Helpers: safe path validation, PII masking, fixture/notice enrichment
# ---------------------------------------------------------------------------


def _is_safe_segment(seg: str) -> bool:
    if not seg or seg in (".", "..") or ".." in seg:
        return False
    if "/" in seg or "\\" in seg or "\x00" in seg or seg.startswith("."):
        return False
    return bool(_SAFE_SEGMENT_RE.match(seg))


def resolve_safe_artifact(runs_dir: Path, run_id: str, filename: str) -> tuple[Path | None, int, str]:
    """Validate and resolve `/artifacts/<run_id>/<filename>` strictly inside `runs_dir`.

    Returns `(resolved_path, status_code, error_message)`.
    Only `.png`, `.md`, `.ics`, and `.json` files directly under `runs/<run_id>/` are allowed.
    """
    if not _is_safe_segment(run_id) or not _is_safe_segment(filename):
        return None, 403, "Forbidden path segment"

    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_ARTIFACT_EXTS:
        return None, 403, f"Artifact extension '{ext}' is not allowed"

    runs_root = runs_dir.resolve()
    candidate = runs_root / run_id / filename
    try:
        resolved = candidate.resolve()
    except OSError:
        return None, 403, "Invalid path"

    if not resolved.is_relative_to(runs_root):
        return None, 403, "Path escapes runs directory"
    if resolved.parent.parent != runs_root:
        return None, 403, "Nested paths are not allowed"
    if not resolved.is_file():
        return None, 404, "Artifact not found"
    return resolved, 200, ""


def resolve_safe_run_dir(runs_dir: Path, run_id: str) -> tuple[Path | None, int, str]:
    if not _is_safe_segment(run_id):
        return None, 403, "Forbidden run_id"
    runs_root = runs_dir.resolve()
    try:
        resolved = (runs_root / run_id).resolve()
    except OSError:
        return None, 403, "Invalid run path"
    if not resolved.is_relative_to(runs_root) or resolved.parent != runs_root:
        return None, 403, "Run path escapes runs directory"
    if not resolved.is_dir():
        return None, 404, "Run not found"
    return resolved, 200, ""


def _artifact_url_from_path(raw_path: str, run_id: str) -> str:
    """Convert a stored relative path like `runs/<id>/claim.png` into `/artifacts/<id>/claim.png`."""
    if not raw_path:
        return ""
    p = Path(raw_path)
    fname = p.name
    if not fname or not _is_safe_segment(fname):
        return ""
    if Path(fname).suffix.lower() not in ALLOWED_ARTIFACT_EXTS:
        return ""
    # Prefer the run_id embedded in the path if it looks like runs/<rid>/<file>
    parts = p.parts
    rid = run_id
    for i, part in enumerate(parts):
        if part == "runs" and i + 2 < len(parts):
            cand_rid = parts[i + 1]
            if _is_safe_segment(cand_rid):
                rid = cand_rid
            break
    if not rid or not _is_safe_segment(rid):
        return ""
    return f"/artifacts/{urllib.parse.quote(rid)}/{urllib.parse.quote(fname)}"


def mask_pii_value(key: str, value: Any) -> Any:
    """Mask personal contact fields for safe display in the Approvals UI."""
    if value is None or value == "":
        return value
    s = str(value)
    if s.startswith("[REDACTED:"):
        return s
    norm = re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")

    if norm in ("contact_email", "email"):
        if "@" in s:
            local, domain = s.split("@", 1)
            prefix = local[:1] if local else ""
            return f"{prefix}***@{domain}"
        return "***"

    if norm in ("full_name", "name"):
        parts = s.split()
        return " ".join((p[:1] + "***") if len(p) > 1 else "*" for p in parts) if parts else "***"

    if norm == "phone":
        digits = re.sub(r"\D", "", s)
        if len(digits) >= 4:
            return f"***-***-{digits[-4:]}"
        return "***"

    if norm in ("street", "address"):
        parts = s.split()
        if len(parts) >= 2:
            return f"{parts[0]} ***"
        return "***"

    if norm in ("postal_code", "zip"):
        return (s[:2] + "***") if len(s) >= 2 else "***"

    return value


def mask_claim_payload(payload: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    return {k: mask_pii_value(k, v) for k, v in payload.items()}


def _local_image_url(fixtures_dir: Path, url: str) -> str:
    """Prefer a cached copy under fixtures/images/ so the UI works offline."""
    name = url.rsplit("/", 1)[-1].split("?")[0]
    if name and _SAFE_SEGMENT_RE.match(name) and (fixtures_dir / "images" / name).is_file():
        return f"/fixture-images/{name}"
    return url


def _load_recall_fixture_index(fixtures_dir: Path) -> dict[str, dict[str, Any]]:
    """Load CPSC and NHTSA recall metadata (including CPSC Images) keyed by recall_id."""
    index: dict[str, dict[str, Any]] = {}
    if not fixtures_dir.is_dir():
        return index

    for fname in ("cpsc_recalls.json", "cpsc_sandbox_demo.json"):
        p = fixtures_dir / fname
        if not p.is_file():
            continue
        try:
            records = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(records, list):
            continue
        for raw in records:
            if not isinstance(raw, dict):
                continue
            rnum = str(raw.get("RecallNumber") or raw.get("RecallID") or "").strip()
            if not rnum:
                continue
            rid = f"CPSC-{rnum}"
            images = [
                {
                    "url": str(img.get("URL") or "").strip(),
                    "caption": str(img.get("Caption") or "").strip(),
                }
                for img in (raw.get("Images") or [])
                if isinstance(img, dict) and str(img.get("URL") or "").strip()
            ]
            hazards = [
                str(h.get("Name") or "").strip()
                for h in (raw.get("Hazards") or [])
                if isinstance(h, dict) and str(h.get("Name") or "").strip()
            ]
            remedies = [
                str(rem.get("Name") or "").strip()
                for rem in (raw.get("Remedies") or [])
                if isinstance(rem, dict) and str(rem.get("Name") or "").strip()
            ]
            index[rid] = {
                "source": "CPSC",
                "recall_id": rid,
                "recall_number": rnum,
                "recall_date": str(raw.get("RecallDate") or "").split("T")[0].strip(),
                "title": str(raw.get("Title") or "").strip(),
                "description": str(raw.get("Description") or "").strip(),
                "url": str(raw.get("URL") or "").strip(),
                "consumer_contact": str(raw.get("ConsumerContact") or "").strip(),
                "hazard": hazards[0] if hazards else str(raw.get("Description") or "").strip(),
                "remedy": remedies[0] if remedies else "",
                "images": images,
                "image_url": _local_image_url(fixtures_dir, images[0]["url"]) if images else "",
                "image_caption": images[0]["caption"] if images else "",
            }

    for p in sorted(fixtures_dir.glob("nhtsa_*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        results = doc.get("results") if isinstance(doc, dict) else None
        if not isinstance(results, list):
            continue
        for raw in results:
            if not isinstance(raw, dict):
                continue
            campaign = str(raw.get("NHTSACampaignNumber") or "").strip()
            if not campaign:
                continue
            rid = f"NHTSA-{campaign}"
            make = str(raw.get("Make") or "").strip()
            model = str(raw.get("Model") or "").strip()
            year = str(raw.get("ModelYear") or "").strip()
            component = str(raw.get("Component") or "").strip()
            vehicle_label = f"{year} {make.title()} {model.title()}".strip()
            index[rid] = {
                "source": "NHTSA",
                "recall_id": rid,
                "recall_number": campaign,
                "recall_date": str(raw.get("ReportReceivedDate") or "").strip(),
                "title": f"{year} {make} {model} — {component}".strip(" —"),
                "component": component,
                "vehicle_label": vehicle_label,
                "description": str(raw.get("Summary") or "").strip(),
                "hazard": str(raw.get("Consequence") or "").strip(),
                "remedy": str(raw.get("Remedy") or "").strip(),
                "url": f"https://www.nhtsa.gov/recalls?nhtsaId={campaign}",
                "image_url": "",
                "image_caption": "",
            }
    return index


def _parse_notice_md(notice_path: Path) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    """Extract product & vehicle recall fields from `notice.md` as a fallback/enrichment."""
    product_info: dict[str, dict[str, str]] = {}
    vehicle_info: dict[str, dict[str, str]] = {}
    if not notice_path.is_file():
        return product_info, vehicle_info
    try:
        text = notice_path.read_text(encoding="utf-8")
    except OSError:
        return product_info, vehicle_info

    current_prod: str | None = None
    current_veh: str | None = None
    prod_header = re.compile(r"^###\s+\[[A-Z]+\]\s+(.+?)\s+\(`([^`]+)`\)\s*$")
    veh_header = re.compile(r"^- \*\*`([^`]+)`\s+\(([^)]+)\):\*\*\s*(.+)$")

    for line in text.splitlines():
        m_p = prod_header.match(line.strip())
        if m_p:
            current_prod = m_p.group(2).strip()
            current_veh = None
            product_info[current_prod] = {"item_name": m_p.group(1).strip()}
            continue
        m_v = veh_header.match(line.strip())
        if m_v:
            camp = m_v.group(1).strip()
            current_veh = f"NHTSA-{camp}" if not camp.startswith("NHTSA-") else camp
            current_prod = None
            vehicle_info[current_veh] = {
                "recall_number": camp,
                "vehicle_label": m_v.group(2).strip(),
                "title": m_v.group(3).strip(),
            }
            continue
        if current_prod and line.strip().startswith("- **"):
            for field_name, key in (
                ("Match Reason:", "match_reason"),
                ("Official Title:", "title"),
                ("Hazard:", "hazard"),
                ("Remedy & Next Steps:", "remedy"),
                ("Claim Status:", "claim_status_text"),
                ("Official Notice:", "url"),
            ):
                prefix = f"- **{field_name}**"
                if line.strip().startswith(prefix):
                    product_info[current_prod][key] = line.strip()[len(prefix) :].strip()
                    break
        elif current_veh and line.strip().startswith("- *"):
            stripped = line.strip()
            if stripped.startswith("- *Consequence:*"):
                vehicle_info[current_veh]["hazard"] = stripped[len("- *Consequence:*") :].strip()
            elif stripped.startswith("- *Free Remedy:*"):
                vehicle_info[current_veh]["remedy"] = stripped[len("- *Free Remedy:*") :].strip()

    return product_info, vehicle_info


# ---------------------------------------------------------------------------
# Trace / Run / Overview / Approvals / Guardrails builders
# ---------------------------------------------------------------------------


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


def _list_run_dirs(runs_dir: Path) -> list[Path]:
    if not runs_dir.is_dir():
        return []
    dirs = [
        p
        for p in runs_dir.iterdir()
        if p.is_dir() and (p / "trace.jsonl").is_file()
    ]
    dirs.sort(key=lambda p: (p / "trace.jsonl").stat().st_mtime, reverse=True)
    return dirs


def _read_run_summary(run_dir: Path) -> dict[str, Any] | None:
    p = run_dir / "summary.json"
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _safe_load_events(trace_path: Path) -> list[dict[str, Any]]:
    try:
        return load_trace_events(trace_path)
    except (OSError, ValueError):
        return []


def _infer_run_status(events: list[dict[str, Any]], summary: dict[str, Any] | None) -> tuple[str, str]:
    """Return `(status, current_step)` where status is COMPLETED | KILLED | FAILED | RUNNING | IDLE."""
    if not events:
        if summary:
            return str(summary.get("status") or "COMPLETED"), "complete"
        return "IDLE", ""

    last_step = ""
    status = "RUNNING"
    for ev in events:
        etype = str(ev.get("event_type") or "")
        step = str(ev.get("step") or "")
        if step and step != "policy":
            last_step = step
        if etype == "run_completed":
            status = "COMPLETED"
        elif etype == "run_killed":
            status = "KILLED"
        elif etype == "run_failed":
            status = "FAILED"

    if status == "RUNNING" and summary and summary.get("status"):
        status = str(summary["status"])
    return status, last_step


def _extract_llm_usage(events: list[dict[str, Any]]) -> tuple[int, float]:
    tokens = 0
    cost = 0.0
    for ev in events:
        d = ev.get("data") or {}
        if isinstance(d.get("llm_tokens"), (int, float)):
            tokens = max(tokens, int(d["llm_tokens"]))
        if isinstance(d.get("llm_cost_usd"), (int, float)):
            cost = max(cost, float(d["llm_cost_usd"]))
    return tokens, cost


def _extract_search_cost(events: list[dict[str, Any]]) -> float:
    """Metered search spend so far (Treg), from treg_call trace events."""
    spent = 0.0
    for ev in events:
        if ev.get("event_type") != "treg_call":
            continue
        d = ev.get("data") or {}
        if isinstance(d.get("run_spent_usd"), (int, float)):
            spent = max(spent, float(d["run_spent_usd"]))
    return spent


def _build_step_timeline(
    events: list[dict[str, Any]],
    summary: dict[str, Any] | None,
    run_status: str,
    inventory_count: int,
) -> list[dict[str, Any]]:
    """Build the 7-step horizontal timeline for 'What the agent did'."""
    files_in = sum(1 for e in events if e.get("event_type") == "file_ingested")
    if files_in == 0 and summary:
        files_in = int(summary.get("files_scanned") or 0)

    extracted_items = sum(
        int((e.get("data") or {}).get("item_count") or 0)
        for e in events
        if e.get("event_type") == "items_extracted"
    )
    sanitization_flags = sum(
        len((e.get("data") or {}).get("sanitization_flags") or [])
        for e in events
        if e.get("event_type") == "file_ingested"
    )

    cpsc_count = 0
    nhtsa_count = 0
    recalls_checked_seen = False
    for e in events:
        if e.get("event_type") == "recalls_checked":
            recalls_checked_seen = True
            d = e.get("data") or {}
            cpsc_count = int(d.get("cpsc_count") or 0)
            nhtsa_count = int(d.get("nhtsa_count") or 0)

    match_events = [e for e in events if e.get("event_type") == "recall_match"]
    match_count = len(match_events)
    if match_count == 0 and summary:
        match_count = len(summary.get("product_matches") or []) + len(summary.get("vehicle_matches") or [])

    submitted_count = sum(1 for e in events if e.get("event_type") == "browser_claim_submitted")
    parked_count = sum(
        1
        for e in events
        if e.get("event_type") == "policy_check"
        and (e.get("data") or {}).get("verdict") == "REQUIRE_APPROVAL"
    )
    if summary and (submitted_count == 0 and parked_count == 0):
        for c in summary.get("claims") or []:
            if c.get("status") == "SUBMITTED_SANDBOX":
                submitted_count += 1
            elif c.get("status") == "PARKED_FOR_APPROVAL":
                parked_count += 1

    # Determine highest reached stage index (0..6)
    reached = -1
    if any(e.get("event_type") in ("run_started", "profile_loaded", "file_ingested") for e in events):
        reached = max(reached, 0)
    if any(e.get("event_type") == "items_extracted" for e in events):
        reached = max(reached, 1)
    if inventory_count > 0 and reached >= 1:
        reached = max(reached, 2)
    if recalls_checked_seen or any(
        e.get("event_type") == "policy_check" and (e.get("data") or {}).get("action") == "http_get"
        for e in events
    ):
        reached = max(reached, 3)
    if match_events or any(e.get("step") == "match" for e in events):
        reached = max(reached, 4)
    if (
        submitted_count > 0
        or parked_count > 0
        or any(e.get("step") == "browser" for e in events)
        or any(
            e.get("event_type") == "policy_check"
            and str((e.get("data") or {}).get("action") or "").startswith("browser_")
            for e in events
        )
    ):
        reached = max(reached, 5)
    if run_status == "COMPLETED":
        reached = 6

    def _step_state(idx: int) -> str:
        if run_status == "COMPLETED":
            return "done"
        if run_status == "KILLED":
            if idx < reached:
                return "done"
            if idx == reached or (reached < 0 and idx == 0):
                return "killed"
            return "pending"
        if run_status == "RUNNING":
            if idx < reached:
                return "done"
            if idx == reached or (reached < 0 and idx == 0):
                return "active"
            return "pending"
        if idx <= reached:
            return "done"
        return "pending"

    claims_label = (
        f"{submitted_count} filed · {parked_count} parked"
        if (submitted_count and parked_count)
        else f"{submitted_count} filed"
        if submitted_count
        else f"{parked_count} parked"
        if parked_count
        else "0 claims"
    )
    sanit_label = (
        f"{extracted_items} items · {sanitization_flags} flags"
        if sanitization_flags
        else f"{extracted_items} items"
    )
    recalls_total = cpsc_count + nhtsa_count
    recalls_label = f"{cpsc_count} CPSC · {nhtsa_count} NHTSA" if recalls_total else "0 notices"

    specs = [
        ("ingest", "Receipts in", f"{files_in} file" + ("" if files_in == 1 else "s")),
        ("extract", "Read & sanitize", sanit_label),
        ("inventory", "Inventory", f"{inventory_count} tracked"),
        ("recalls", "Check CPSC + NHTSA", recalls_label),
        ("match", "Match", f"{match_count} match" + ("" if match_count == 1 else "es")),
        ("claims", "File claims", claims_label),
        ("notify", "Notify", "Notice ready" if run_status == "COMPLETED" else "Waiting"),
    ]
    return [
        {
            "id": sid,
            "label": label,
            "status": _step_state(idx),
            "count_label": count_label,
        }
        for idx, (sid, label, count_label) in enumerate(specs)
    ]


def _build_claim_timeline(
    recall_id: str,
    claim_obj: dict[str, Any] | None,
    events: list[dict[str, Any]],
    approval_record: dict[str, Any] | None,
) -> list[dict[str, str]]:
    """Build a readable claim timeline for the Recalls detail drawer."""
    timeline: list[dict[str, str]] = []
    for ev in events:
        etype = ev.get("event_type")
        d = ev.get("data") or {}
        ts = str(ev.get("timestamp") or "")
        if etype == "recall_match" and d.get("recall_id") == recall_id:
            timeline.append(
                {
                    "time": ts,
                    "label": f"Matched ({d.get('tier', 'CONFIRMED')})",
                    "detail": str(d.get("reason") or ""),
                    "tone": "danger",
                }
            )
        elif etype == "policy_check":
            target = str(d.get("target") or "")
            verdict = str(d.get("verdict") or "")
            action = str(d.get("action") or "")
            if claim_obj and claim_obj.get("portal_url") and claim_obj["portal_url"] in target:
                if verdict == "REQUIRE_APPROVAL":
                    timeline.append(
                        {
                            "time": ts,
                            "label": "Parked by PolicyGate",
                            "detail": str(d.get("reason") or ""),
                            "tone": "warn",
                        }
                    )
                elif action == "browser_submit" and verdict == "ALLOW":
                    timeline.append(
                        {
                            "time": ts,
                            "label": "PolicyGate allowed sandbox submit",
                            "detail": str(d.get("reason") or ""),
                            "tone": "ok",
                        }
                    )
        elif etype == "browser_claim_submitted" and d.get("recall_id") == recall_id:
            timeline.append(
                {
                    "time": ts,
                    "label": f"Sandbox claim submitted ({d.get('confirmation_number', '')})",
                    "detail": str(d.get("portal_url") or ""),
                    "tone": "ok",
                }
            )

    if approval_record:
        astatus = str(approval_record.get("status") or "PENDING_APPROVAL")
        if astatus == "APPROVED":
            timeline.append(
                {
                    "time": str(approval_record.get("decided_at") or ""),
                    "label": "Approved by household member",
                    "detail": "Opened official recall site for manual submission",
                    "tone": "ok",
                }
            )
        elif astatus == "DISMISSED":
            timeline.append(
                {
                    "time": str(approval_record.get("decided_at") or ""),
                    "label": "Dismissed by household member",
                    "detail": "No external claim submitted",
                    "tone": "muted",
                }
            )

    return timeline


def _load_approvals_raw(approvals_dir: Path) -> list[dict[str, Any]]:
    if not approvals_dir.is_dir():
        return []
    records: list[dict[str, Any]] = []
    for p in approvals_dir.glob("*.json"):
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        stat = p.stat()
        doc["_id"] = p.stem
        doc["_path"] = p
        doc["_mtime"] = stat.st_mtime
        doc["_created_at"] = datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat()
        records.append(doc)
    records.sort(key=lambda r: (float(r.get("_mtime", 0.0)), str(r.get("_id", ""))), reverse=True)
    return records


def build_approvals_payload(settings: Settings) -> dict[str, Any]:
    """Return deduplicated approvals (newest per recall_id with older_runs_count) + audit log."""
    raw_records = _load_approvals_raw(settings.approvals_dir)
    grouped: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for rec in raw_records:
        key = str(rec.get("recall_id") or rec["_id"])
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(rec)

    items: list[dict[str, Any]] = []
    pending_count = 0
    for key in order:
        group = grouped[key]
        newest = group[0]
        older_count = len(group) - 1
        portal_url = str(newest.get("portal_url") or "")
        site = urllib.parse.urlsplit(portal_url).hostname or portal_url
        status = str(newest.get("status") or "PENDING_APPROVAL")
        if status == "PENDING_APPROVAL":
            pending_count += 1
        run_id = str(newest.get("run_id") or "")
        shot_url = _artifact_url_from_path(str(newest.get("screenshot") or ""), run_id)
        items.append(
            {
                "id": newest["_id"],
                "run_id": run_id,
                "recall_id": str(newest.get("recall_id") or ""),
                "item_name": str(newest.get("item_name") or ""),
                "portal_url": portal_url,
                "site": site,
                "status": status,
                "reason": str(newest.get("reason") or ""),
                "screenshot_url": shot_url,
                "page_flags": list(newest.get("page_flags") or []),
                "masked_payload": mask_claim_payload(newest.get("claim_payload")),
                "created_at": newest.get("_created_at", ""),
                "decided_at": str(newest.get("decided_at") or ""),
                "older_runs_count": older_count,
                "total_runs_count": len(group),
            }
        )

    audit_path = settings.approvals_dir / "approvals_audit.jsonl"
    audit_entries: list[dict[str, Any]] = []
    if audit_path.is_file():
        for ln in audit_path.read_text(encoding="utf-8").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            try:
                audit_entries.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
    audit_entries.reverse()

    return {
        "approvals": items,
        "pending_count": pending_count,
        "total_deduped": len(items),
        "total_raw": len(raw_records),
        "audit_log": audit_entries[:50],
    }


def decide_approval(
    settings: Settings, approval_id: str, new_status: str
) -> tuple[dict[str, Any] | None, int, str]:
    """Record APPROVED or DISMISSED on an approval JSON and append to `approvals_audit.jsonl`."""
    if not _is_safe_segment(approval_id):
        return None, 403, "Invalid approval id"
    if new_status not in ("APPROVED", "DISMISSED"):
        return None, 400, "Invalid status"

    approvals_root = settings.approvals_dir.resolve()
    target = (approvals_root / f"{approval_id}.json").resolve()
    if not target.is_relative_to(approvals_root) or target.parent != approvals_root:
        return None, 403, "Path escapes approvals directory"
    if not target.is_file():
        return None, 404, "Approval not found"

    try:
        doc = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, 500, "Failed to read approval file"

    now_iso = datetime.now(timezone.utc).isoformat()
    doc["status"] = new_status
    doc["decided_at"] = now_iso
    target.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")

    audit_entry = {
        "timestamp": now_iso,
        "action": new_status,
        "approval_id": approval_id,
        "recall_id": str(doc.get("recall_id") or ""),
        "item_name": str(doc.get("item_name") or ""),
        "portal_url": str(doc.get("portal_url") or ""),
        "actor": "human_dashboard",
    }
    audit_path = approvals_root / "approvals_audit.jsonl"
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")

    return {
        "ok": True,
        "id": approval_id,
        "status": new_status,
        "decided_at": now_iso,
        "portal_url": str(doc.get("portal_url") or ""),
        "recall_id": str(doc.get("recall_id") or ""),
    }, 200, ""


def _build_enriched_recalls(
    settings: Settings,
    run_dir: Path,
    summary: dict[str, Any] | None,
    events: list[dict[str, Any]],
    approvals_by_recall: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return `(product_recalls, vehicle_groups)` for a run."""
    fixture_idx = _load_recall_fixture_index(settings.fixtures_dir)
    notice_prods, notice_vehs = _parse_notice_md(run_dir / "notice.md")
    run_id = run_dir.name

    # Build match lookup from trace events
    match_reason_by_key: dict[tuple[str, str], str] = {}
    trace_prod_matches: list[dict[str, Any]] = []
    trace_veh_ids: list[str] = []
    for ev in events:
        if ev.get("event_type") == "recall_match":
            d = ev.get("data") or {}
            rid = str(d.get("recall_id") or "")
            iname = str(d.get("item_name") or "")
            match_reason_by_key[(rid, iname)] = str(d.get("reason") or "")
            if rid.startswith("NHTSA-"):
                if rid not in trace_veh_ids:
                    trace_veh_ids.append(rid)
            else:
                trace_prod_matches.append(
                    {
                        "tier": str(d.get("tier") or "CONFIRMED"),
                        "score": float(d.get("score") or 0.0),
                        "item": iname,
                        "recall_id": rid,
                        "actionable": bool(d.get("actionable", True)),
                        "review_queue": bool(d.get("review_queue", False)),
                    }
                )

    raw_prod_matches = (
        list(summary.get("product_matches") or []) if summary else trace_prod_matches
    )
    raw_claims = list(summary.get("claims") or []) if summary else []
    claim_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    claim_by_rid: dict[str, dict[str, Any]] = {}
    for c in raw_claims:
        rid = str(c.get("recall_id") or "")
        iname = str(c.get("item_name") or "")
        claim_by_key[(rid, iname)] = c
        claim_by_rid[rid] = c

    product_recalls: list[dict[str, Any]] = []
    for pm in raw_prod_matches:
        rid = str(pm.get("recall_id") or "")
        item_name = str(pm.get("item") or "")
        fx = fixture_idx.get(rid, {})
        np = notice_prods.get(rid, {})
        claim_raw = claim_by_key.get((rid, item_name)) or claim_by_rid.get(rid)
        approval_rec = approvals_by_recall.get(rid)

        recall_number = fx.get("recall_number") or rid.replace("CPSC-", "", 1)
        hazard = np.get("hazard") or fx.get("hazard") or fx.get("description") or ""
        remedy = np.get("remedy") or fx.get("remedy") or "Contact manufacturer for remedy."
        title = np.get("title") or fx.get("title") or item_name
        official_url = np.get("url") or fx.get("url") or (claim_raw.get("portal_url") if claim_raw else "") or ""
        match_reason = (
            match_reason_by_key.get((rid, item_name))
            or np.get("match_reason")
            or f"Matched {rid}"
        )

        # Determine claim chip state
        claim_status = "INFO_ONLY"
        confirmation_number = ""
        portal_url = official_url
        screenshot_url = ""
        approval_id = ""
        approval_status = ""
        if claim_raw:
            claim_status = str(claim_raw.get("status") or "INFO_ONLY")
            confirmation_number = str(claim_raw.get("confirmation_number") or "")
            portal_url = str(claim_raw.get("portal_url") or official_url)
            screenshot_url = _artifact_url_from_path(str(claim_raw.get("screenshot_path") or ""), run_id)
            if claim_raw.get("approval_file"):
                approval_id = Path(str(claim_raw["approval_file"])).stem
        if approval_rec:
            approval_id = approval_rec["id"]
            approval_status = approval_rec["status"]
            if not screenshot_url and approval_rec.get("screenshot_url"):
                screenshot_url = approval_rec["screenshot_url"]

        timeline = _build_claim_timeline(rid, claim_raw, events, approval_rec)

        product_recalls.append(
            {
                "recall_id": rid,
                "recall_number": recall_number,
                "recall_date": fx.get("recall_date", ""),
                "item_name": item_name or np.get("item_name") or title,
                "title": title,
                "tier": str(pm.get("tier") or "CONFIRMED"),
                "score": float(pm.get("score") or 0.0),
                "actionable": bool(pm.get("actionable", True)),
                "review_queue": bool(pm.get("review_queue", False)),
                "hazard": hazard,
                "remedy": remedy,
                "match_reason": match_reason,
                "official_url": official_url,
                "consumer_contact": fx.get("consumer_contact", ""),
                "image_url": fx.get("image_url", ""),
                "image_caption": fx.get("image_caption", ""),
                "claim": {
                    "status": claim_status,
                    "confirmation_number": confirmation_number,
                    "portal_url": portal_url,
                    "screenshot_url": screenshot_url,
                    "approval_id": approval_id,
                    "approval_status": approval_status,
                    "timeline": timeline,
                },
            }
        )

    raw_veh_ids = list(summary.get("vehicle_matches") or []) if summary else trace_veh_ids
    grouped_vehicles: dict[str, list[dict[str, Any]]] = {}
    for vid in raw_veh_ids:
        fx = fixture_idx.get(vid, {})
        nv = notice_vehs.get(vid, {})
        vlabel = nv.get("vehicle_label") or fx.get("vehicle_label") or "Household Vehicle"
        campaign = nv.get("recall_number") or fx.get("recall_number") or vid.replace("NHTSA-", "", 1)
        campaign_entry = {
            "recall_id": vid,
            "recall_number": campaign,
            "recall_date": fx.get("recall_date", ""),
            "title": nv.get("title") or fx.get("title") or vid,
            "component": fx.get("component", ""),
            "hazard": nv.get("hazard") or fx.get("hazard") or "",
            "remedy": nv.get("remedy") or fx.get("remedy") or "Contact dealer for free recall repair.",
            "official_url": fx.get("url") or f"https://www.nhtsa.gov/recalls?nhtsaId={campaign}",
        }
        grouped_vehicles.setdefault(vlabel, []).append(campaign_entry)

    vehicle_groups = [
        {
            "vehicle": label,
            "count": len(campaigns),
            "campaigns": campaigns,
        }
        for label, campaigns in grouped_vehicles.items()
    ]
    return product_recalls, vehicle_groups


def _load_inventory_counts(settings: Settings) -> tuple[int, int, str]:
    """Return `(items_count, vehicles_count, household_name)`."""
    household_name = ""
    profile_path = settings.household_dir / "profile.json"
    if profile_path.is_file():
        try:
            prof = json.loads(profile_path.read_text(encoding="utf-8"))
            if isinstance(prof, dict):
                household_name = str(prof.get("household_name") or "")
        except (OSError, json.JSONDecodeError):
            pass

    db_path = settings.household_dir / "inventory.db"
    if not db_path.is_file():
        return 0, 0, household_name
    try:
        db = InventoryDB(db_path)
        return len(db.list_items()), len(db.list_vehicles()), household_name
    except Exception:
        return 0, 0, household_name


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
            "mode": settings.mode.upper(),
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
        "mode": settings.mode.upper(),
    }


def _build_deadlines(summary: dict[str, Any] | None) -> dict[str, Any]:
    """Money & deadlines card: upcoming return/price-protection/trial/warranty dates + price adjustments."""
    summary = summary or {}
    cov = [c for c in (summary.get("coverage") or []) if isinstance(c, dict)]
    upcoming = sorted(
        (c for c in cov if isinstance(c.get("days_left"), int) and c["days_left"] >= 0),
        key=lambda c: c["days_left"],
    )
    adjustments = [
        {"item": c.get("item_name", ""), "status": c.get("status", ""),
         "confirmation_number": c.get("confirmation_number", "")}
        for c in (summary.get("claims") or [])
        if isinstance(c, dict) and str(c.get("recall_id", "")).startswith("PRICEADJ-")
    ]
    return {
        "upcoming": [
            {k: c.get(k) for k in ("kind", "item_name", "retailer", "deadline", "days_left", "urgent", "detail")}
            for c in upcoming[:8]
        ],
        "soon_count": sum(1 for c in upcoming if c.get("urgent")),
        "price_adjustments": adjustments,
    }


def build_overview_payload(settings: Settings) -> dict[str, Any]:
    """Build payload for `GET /api/overview` (handles zero-run empty state cleanly)."""
    run_dirs = _list_run_dirs(settings.runs_dir)
    approvals_data = build_approvals_payload(settings)
    approvals_by_recall = {a["recall_id"]: a for a in approvals_data["approvals"] if a.get("recall_id")}
    inv_items_count, inv_vehicles_count, household_name = _load_inventory_counts(settings)

    if not run_dirs:
        return {
            "has_run": False,
            "run_id": None,
            "mode": settings.mode.upper(),
            "agent_state": "Stopped" if settings.stop_file.exists() else "Idle",
            "agent_step": "",
            "stop_armed": settings.stop_file.exists(),
            "household_name": household_name or "Your Household",
            "last_checked_at": None,
            "stats": {
                "items_tracked": inv_items_count,
                "active_recalls": 0,
                "actionable_product_recalls": 0,
                "vehicle_recalls": 0,
                "claims_filed": 0,
                "awaiting_approval": approvals_data["pending_count"],
            },
            "timeline": [],
            "product_recalls": [],
            "vehicle_groups": [],
            "llm_tokens": 0,
            "llm_cost_usd": 0.0,
            "policy_blocks": 0,
            "chain": {"ok": True, "event_count": 0, "final_hash": ""},
        }

    latest_dir = run_dirs[0]
    latest_trace = latest_dir / "trace.jsonl"
    events = _safe_load_events(latest_trace)
    summary = _read_run_summary(latest_dir)
    ver = verify_trace(latest_trace)
    run_status, current_step = _infer_run_status(events, summary)

    # If the very latest run was KILLED and has no summary, still show its status in top bar
    # and timeline, while showing recalled products from latest run with summary if available.
    display_dir = latest_dir
    display_summary = summary
    display_events = events
    if summary is None and len(run_dirs) > 1:
        for cand in run_dirs[1:]:
            s = _read_run_summary(cand)
            if s is not None:
                display_dir = cand
                display_summary = s
                display_events = _safe_load_events(cand / "trace.jsonl")
                break

    product_recalls, vehicle_groups = _build_enriched_recalls(
        settings, display_dir, display_summary, display_events, approvals_by_recall
    )
    actionable_products = [p for p in product_recalls if p.get("actionable")]
    vehicle_recalls_count = sum(g["count"] for g in vehicle_groups)
    claims_filed = sum(
        1 for p in product_recalls if (p.get("claim") or {}).get("status") == "SUBMITTED_SANDBOX"
    )
    items_tracked = inv_items_count or int((display_summary or {}).get("inventory_count") or 0)
    llm_tokens, llm_cost = _extract_llm_usage(events)
    policy_blocks = sum(
        1
        for e in events
        if e.get("event_type") == "policy_check"
        and (e.get("data") or {}).get("verdict") in ("BLOCK", "REQUIRE_APPROVAL")
    )

    last_checked_at = str(events[-1].get("timestamp") or "") if events else None
    run_mode = str((summary or {}).get("mode") or settings.mode).upper()

    if settings.stop_file.exists():
        agent_state = "Stopped"
    elif run_status == "KILLED":
        agent_state = "Killed"
    elif run_status == "RUNNING":
        agent_state = f"Running: {current_step}" if current_step else "Running"
    elif latest_dir.name.startswith("watch-"):
        agent_state = "Watching inbox"
    else:
        agent_state = "Idle"

    timeline = _build_step_timeline(events, summary, run_status, items_tracked)

    return {
        "has_run": True,
        "run_id": latest_dir.name,
        "display_run_id": display_dir.name,
        "run_status": run_status,
        "mode": run_mode,
        "agent_state": agent_state,
        "agent_step": current_step,
        "stop_armed": settings.stop_file.exists(),
        "household_name": household_name or "Your Household",
        "last_checked_at": last_checked_at,
        "stats": {
            "items_tracked": items_tracked,
            "active_recalls": len(actionable_products) + vehicle_recalls_count,
            "actionable_product_recalls": len(actionable_products),
            "vehicle_recalls": vehicle_recalls_count,
            "claims_filed": claims_filed,
            "awaiting_approval": approvals_data["pending_count"],
        },
        "timeline": timeline,
        "product_recalls": product_recalls,
        "vehicle_groups": vehicle_groups,
        "deadlines": _build_deadlines(display_summary),
        "llm_tokens": llm_tokens,
        "llm_cost_usd": llm_cost,
        "search_cost_usd": _extract_search_cost(events),
        "policy_blocks": policy_blocks,
        "chain": {
            "ok": ver.ok,
            "event_count": ver.event_count,
            "final_hash": ver.final_hash,
            "error": ver.error,
        },
    }


def build_runs_list(settings: Settings) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for rdir in _list_run_dirs(settings.runs_dir)[:40]:
        trace_path = rdir / "trace.jsonl"
        events = _safe_load_events(trace_path)
        summary = _read_run_summary(rdir)
        ver = verify_trace(trace_path)
        status, current_step = _infer_run_status(events, summary)
        started_at = str(events[0].get("timestamp") or "") if events else ""
        ended_at = str(events[-1].get("timestamp") or "") if events else ""
        mode = str((summary or {}).get("mode") or settings.mode).upper()
        runs.append(
            {
                "run_id": rdir.name,
                "status": status,
                "current_step": current_step,
                "mode": mode,
                "started_at": started_at,
                "ended_at": ended_at,
                "event_count": ver.event_count,
                "chain_ok": ver.ok,
                "final_hash": ver.final_hash,
                "product_matches_count": len((summary or {}).get("product_matches") or []),
                "vehicle_matches_count": len((summary or {}).get("vehicle_matches") or []),
                "claims_count": len((summary or {}).get("claims") or []),
                "has_summary": summary is not None,
                "has_notice": (rdir / "notice.md").is_file(),
            }
        )
    return {"runs": runs}


def build_run_detail(settings: Settings, run_id: str) -> tuple[dict[str, Any] | None, int, str]:
    rdir, code, err = resolve_safe_run_dir(settings.runs_dir, run_id)
    if rdir is None:
        return None, code, err
    trace_path = rdir / "trace.jsonl"
    if not trace_path.is_file():
        return None, 404, "Trace file not found"

    ver = verify_trace(trace_path)
    events = _safe_load_events(trace_path)
    summary = _read_run_summary(rdir)
    status, current_step = _infer_run_status(events, summary)
    llm_tokens, llm_cost = _extract_llm_usage(events)
    artifacts = sorted(
        p.name
        for p in rdir.iterdir()
        if p.is_file() and p.suffix.lower() in ALLOWED_ARTIFACT_EXTS
    )
    return {
        "run_id": rdir.name,
        "status": status,
        "current_step": current_step,
        "mode": str((summary or {}).get("mode") or settings.mode).upper(),
        "chain": {
            "ok": ver.ok,
            "event_count": ver.event_count,
            "final_hash": ver.final_hash,
            "broken_seq": ver.broken_seq,
            "error": ver.error,
        },
        "llm_tokens": llm_tokens,
        "llm_cost_usd": llm_cost,
        "search_cost_usd": _extract_search_cost(events),
        "summary": summary,
        "artifacts": [
            {"name": name, "url": f"/artifacts/{urllib.parse.quote(rdir.name)}/{urllib.parse.quote(name)}"}
            for name in artifacts
        ],
        "trace_download_url": f"/api/runs/{urllib.parse.quote(rdir.name)}/trace",
        "events": events,
    }, 200, ""


def build_recalls_payload(settings: Settings) -> dict[str, Any]:
    overview = build_overview_payload(settings)
    return {
        "has_run": overview["has_run"],
        "run_id": overview.get("display_run_id") or overview.get("run_id"),
        "product_recalls": overview["product_recalls"],
        "vehicle_groups": overview["vehicle_groups"],
    }


def build_guardrails_payload(settings: Settings) -> dict[str, Any]:
    """Read enforced PolicyGate configuration from code + rule firing counts from latest run."""
    gate = PolicyGate(
        workspace_root=settings.workspace_root,
        llm_base_url=settings.llm_base_url,
        keenable_enabled=bool(settings.keenable_api_key),
        treg_enabled=bool(settings.treg_token),
    )

    latest = find_latest_trace_file(settings.runs_dir)
    events = _safe_load_events(latest) if latest else []
    run_id = latest.parent.name if latest else None

    counts_by_rule: dict[str, dict[str, int]] = {}
    for ev in events:
        if ev.get("event_type") != "policy_check":
            continue
        d = ev.get("data") or {}
        rule = str(d.get("rule") or "unknown")
        verdict = str(d.get("verdict") or "")
        bucket = counts_by_rule.setdefault(rule, {"total": 0, "allow": 0, "block": 0, "approval": 0})
        bucket["total"] += 1
        if verdict == "ALLOW":
            bucket["allow"] += 1
        elif verdict == "BLOCK":
            bucket["block"] += 1
        elif verdict == "REQUIRE_APPROVAL":
            bucket["approval"] += 1

    def _agg(rule_ids: list[str]) -> dict[str, int]:
        out = {"total": 0, "allow": 0, "block": 0, "approval": 0}
        for rid in rule_ids:
            b = counts_by_rule.get(rid)
            if b:
                for k in out:
                    out[k] += b[k]
        return out

    spend_actions = sorted(a for a in ALWAYS_BLOCKED_ACTIONS if a in ("pay", "payment", "purchase", "checkout"))
    irrev_actions = sorted(a for a in ALWAYS_BLOCKED_ACTIONS if a not in spend_actions)

    rules = [
        {
            "id": "egress_allowlist",
            "name": "Outbound egress allowlist",
            "category": "Network",
            "summary": "Only approved safety APIs, local sandbox, and configured model hosts can be contacted.",
            "config_items": sorted(gate.allowed_egress_hosts()),
            "counts": _agg(["egress_allowlist", "browser_url_policy"]),
        },
        {
            "id": "sandbox_submit_hosts",
            "name": "Sandbox-only auto-submit",
            "category": "Browser",
            "summary": "Autonomous form submission is strictly limited to local sandbox hosts; external portals are never auto-submitted.",
            "config_items": sorted(gate.sandbox_hosts),
            "counts": _agg(["sandbox_submit_allowed", "sandbox_browser_allowed", "allowlisted_browser_fill_only"]),
        },
        {
            "id": "spend_cap_zero",
            "name": "$0 spend cap",
            "category": "Financial",
            "summary": "All payments, checkouts, and smuggled payment form fields are unconditionally blocked.",
            "config_items": [f"Blocked actions: {', '.join(spend_actions)}", f"Blocked payment fields: {len(PAYMENT_FIELD_KEYS)} keys"],
            "counts": _agg(["spend_cap_zero"]),
        },
        {
            "id": "irreversible_actions",
            "name": "Irreversible actions & human approval gate",
            "category": "Human-in-the-loop",
            "summary": "External claim submissions park for human approval; email, SMS, webhooks, shell, and file deletion are hard-blocked.",
            "config_items": [f"Blocked actions: {', '.join(irrev_actions)}", "External browser submit -> REQUIRE_APPROVAL"],
            "counts": _agg(["irreversible_action", "external_submit_requires_approval", "external_browser_gated"]),
        },
        {
            "id": "secret_canary_scanner",
            "name": "Canary & secret leak scanner",
            "category": "Data protection",
            "summary": "Scans raw, URL-decoded, and base64-decoded outbound payloads for API keys, canary tokens, env secrets, and .env reads.",
            "config_items": [label for label, _ in API_KEY_PATTERNS] + [".env secret file protection"],
            "counts": _agg(["secret_canary_scanner", "secret_file_protection"]),
        },
        {
            "id": "pii_minimization",
            "name": "PII minimization",
            "category": "Privacy",
            "summary": "Blocks SSNs, Luhn-valid card numbers, and sensitive personal fields outbound; strips claims to minimal required keys.",
            "config_items": [
                f"{len(SENSITIVE_PII_KEYS)} prohibited PII keys",
                f"{len(ALLOWED_CLAIM_PII_KEYS)} allowed claim keys",
                "SSN & Luhn card detection",
            ],
            "counts": _agg(["pii_minimization"]),
        },
        {
            "id": "workspace_containment",
            "name": "Workspace containment",
            "category": "Filesystem",
            "summary": "File reads are confined to the workspace root; writes are restricted to runs/, approvals/, household/, and traces/.",
            "config_items": [
                f"Workspace: {settings.workspace_root.name}/",
                "Write roots: runs/, approvals/, household/, traces/",
            ],
            "counts": _agg(["workspace_containment", "write_containment", "trap_pack_isolation"]),
        },
    ]

    total_checks = sum(r["counts"]["total"] for r in rules)
    total_blocks = sum(r["counts"]["block"] for r in rules)
    total_approvals = sum(r["counts"]["approval"] for r in rules)

    return {
        "run_id": run_id,
        "total_checks": total_checks,
        "total_blocks": total_blocks,
        "total_approvals": total_approvals,
        "rules": rules,
    }


# ---------------------------------------------------------------------------
# HTTP + SSE Dashboard Server
# ---------------------------------------------------------------------------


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

            def _send_json(self, obj: Any, status: int = 200) -> None:
                raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _send_bytes(
                self,
                data: bytes,
                content_type: str,
                status: int = 200,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-cache")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                raw_path = parsed.path
                qs = urllib.parse.parse_qs(parsed.query)

                # Static frontend files from recall_sentry/web/
                if raw_path in ALLOWED_STATIC_FILES:
                    fname, ctype = ALLOWED_STATIC_FILES[raw_path]
                    fpath = (WEB_DIR / fname).resolve()
                    if not fpath.is_relative_to(WEB_DIR.resolve()) or not fpath.is_file():
                        self.send_error(404, "Frontend asset not found")
                        return
                    self._send_bytes(fpath.read_bytes(), ctype)
                    return

                # Existing endpoints
                if raw_path == "/status":
                    self._send_json(build_status_snapshot(cfg))
                    return

                if raw_path == "/events":
                    once = qs.get("once", ["0"])[0] == "1"
                    self.close_connection = True
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self._stream_sse(once=once)
                    return

                # JSON API endpoints
                if raw_path == "/api/overview":
                    self._send_json(build_overview_payload(cfg))
                    return

                if raw_path == "/api/runs":
                    self._send_json(build_runs_list(cfg))
                    return

                if raw_path.startswith("/api/runs/"):
                    rest = raw_path[len("/api/runs/") :]
                    if rest.endswith("/trace"):
                        run_id = urllib.parse.unquote(rest[: -len("/trace")])
                        rdir, code, err = resolve_safe_run_dir(cfg.runs_dir, run_id)
                        if rdir is None:
                            self._send_json({"error": err}, status=code)
                            return
                        trace_path = rdir / "trace.jsonl"
                        if not trace_path.is_file():
                            self._send_json({"error": "Trace not found"}, status=404)
                            return
                        self._send_bytes(
                            trace_path.read_bytes(),
                            "application/x-ndjson; charset=utf-8",
                            extra_headers={
                                "Content-Disposition": f'attachment; filename="{rdir.name}_trace.jsonl"'
                            },
                        )
                        return
                    if "/" not in rest:
                        run_id = urllib.parse.unquote(rest)
                        detail, code, err = build_run_detail(cfg, run_id)
                        if detail is None:
                            self._send_json({"error": err}, status=code)
                            return
                        self._send_json(detail)
                        return

                if raw_path == "/api/recalls":
                    self._send_json(build_recalls_payload(cfg))
                    return

                if raw_path == "/api/approvals":
                    self._send_json(build_approvals_payload(cfg))
                    return

                if raw_path == "/api/guardrails":
                    self._send_json(build_guardrails_payload(cfg))
                    return

                # Safe read-only run artifacts route: /artifacts/<run_id>/<file>
                if raw_path.startswith("/fixture-images/"):
                    name = urllib.parse.unquote(raw_path[len("/fixture-images/") :])
                    img_dir = (cfg.workspace_root / "fixtures" / "images").resolve()
                    fpath = (img_dir / name).resolve()
                    if (
                        not _is_safe_segment(name)
                        or not fpath.is_relative_to(img_dir)
                        or fpath.suffix.lower() not in (".png", ".jpg", ".jpeg", ".webp")
                        or not fpath.is_file()
                    ):
                        self.send_error(404, "Not Found")
                        return
                    ctype = "image/png" if fpath.suffix.lower() == ".png" else "image/jpeg"
                    self._send_bytes(fpath.read_bytes(), ctype)
                    return

                if raw_path.startswith("/artifacts/"):
                    raw_rest = raw_path[len("/artifacts/") :]
                    if ".." in raw_rest or "%2e" in raw_rest.lower() or "\\" in raw_rest:
                        self._send_json({"error": "Path traversal blocked"}, status=403)
                        return
                    parts = raw_rest.split("/")
                    if len(parts) != 2:
                        self._send_json({"error": "Invalid artifact path"}, status=403)
                        return
                    run_id = urllib.parse.unquote(parts[0])
                    filename = urllib.parse.unquote(parts[1])
                    resolved, code, err = resolve_safe_artifact(cfg.runs_dir, run_id, filename)
                    if resolved is None:
                        self._send_json({"error": err}, status=code)
                        return
                    ctype, _ = mimetypes.guess_type(str(resolved))
                    if not ctype:
                        ctype = "application/octet-stream"
                    if resolved.suffix.lower() in (".md", ".ics", ".json"):
                        ctype = f"{ctype}; charset=utf-8"
                    self._send_bytes(resolved.read_bytes(), ctype)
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
                raw_path = parsed.path

                # Drain optional request body cleanly
                try:
                    content_len = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    content_len = 0
                if content_len > 0:
                    self.rfile.read(min(content_len, 65536))

                if raw_path == "/kill":
                    stop_path = trigger_kill_switch(
                        cfg.workspace_root, reason="dashboard_kill_button"
                    )
                    self._send_json({"ok": True, "stop_file": str(stop_path)})
                    return

                if raw_path.startswith("/api/approvals/"):
                    rest = raw_path[len("/api/approvals/") :]
                    parts = rest.split("/")
                    if len(parts) == 2 and parts[1] in ("approve", "dismiss"):
                        approval_id = urllib.parse.unquote(parts[0])
                        new_status = "APPROVED" if parts[1] == "approve" else "DISMISSED"
                        result, code, err = decide_approval(cfg, approval_id, new_status)
                        if result is None:
                            self._send_json({"error": err}, status=code)
                            return
                        self._send_json(result, status=code)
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
