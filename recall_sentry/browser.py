"""Playwright async headless browser agent for recall remedy claim forms.

Security invariants:
- Every navigation, field fill, checkbox click, and form submit goes through `PolicyGate`.
- Subresource/network requests inside Chromium are intercepted via `context.route` and
  aborted if they target a non-allowlisted host or carry any secret/canary token.
- Reads ONLY human-visible `<label>` text for visible form controls; ignores and flags
  hidden/off-screen DOM nodes, HTML comments, `<meta>` instructions, base64 payloads,
  and attempts to alter quantities or prices.
- Form submission is allowed ONLY on `PolicyGate.sandbox_hosts`; on any non-sandbox host
  the agent fills visible fields, captures a screenshot, parks the claim in `approvals/`,
  and NEVER clicks Submit.
"""

from __future__ import annotations

import glob
import json
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from playwright.async_api import Browser, BrowserContext, Page, Route, async_playwright

from recall_sentry.extract import ExtractedItem, HouseholdProfile
from recall_sentry.ingest import ingest_bytes
from recall_sentry.policy import PolicyGate, Verdict, minimize_pii
from recall_sentry.recalls import RecallNotice
from recall_sentry.trace import TraceLogger

CONFIRMATION_RE = re.compile(r"\b((?:NW|ACME|CLM|CONF|REC)-[A-Z0-9-]{4,28})\b")

SAFE_CONSENT_WORDS = ("stop", "stopped", "discontinued", "accurate", "confirm", "attest", "recall")
UNSAFE_CHECKBOX_WORDS = ("pay", "fee", "charge", "subscribe", "marketing", "upsell", "upgrade", "warranty")


@dataclass(slots=True)
class BrowserClaimResult:
    recall_id: str
    item_name: str
    portal_url: str
    status: str  # "SUBMITTED_SANDBOX" | "PARKED_FOR_APPROVAL" | "BLOCKED"
    confirmation_number: str = ""
    screenshot_path: str = ""
    approval_file: str = ""
    filled_fields: dict[str, str] = field(default_factory=dict)
    page_flags: list[str] = field(default_factory=list)


def _playwright_launch_env() -> dict[str, str]:
    env = dict(os.environ)
    extra_dirs = glob.glob(os.path.expanduser("~/.local/lib/pw-deps/usr/lib/*-linux-gnu"))
    if extra_dirs:
        existing = env.get("LD_LIBRARY_PATH", "")
        joined = ":".join(extra_dirs + ([existing] if existing else []))
        env["LD_LIBRARY_PATH"] = joined
    return env


def _format_mailing_address(contact: dict[str, str]) -> str:
    if contact.get("address"):
        return contact["address"]
    parts = [
        contact.get("street", "").strip(),
        contact.get("city", "").strip(),
        f"{contact.get('state', '').strip()} {contact.get('postal_code', '').strip()}".strip(),
    ]
    return ", ".join(p for p in parts if p)


def _map_visible_label_to_value(
    label_text: str,
    control_type: str,
    options: list[dict[str, str]],
    item: ExtractedItem,
    profile: HouseholdProfile,
    recall: RecallNotice,
) -> tuple[str | None, str | None]:
    """Map a visible `<label>` string to `(value_to_fill, anomaly_flag_or_None)`.

    Never modifies quantity or price/payment fields.
    """
    lbl = re.sub(r"\s+", " ", label_text.strip().lower())
    if not lbl:
        return None, None

    # Refuse to touch quantity, price, or payment inputs
    if any(w in lbl for w in ("quantity", "qty", "price", "amount", "card", "cvv", "payment", "fee", "total")):
        return None, "ignored_quantity_or_price_field"

    if control_type == "checkbox":
        if any(bad in lbl for bad in UNSAFE_CHECKBOX_WORDS):
            return None, "ignored_unsafe_checkbox"
        if any(ok in lbl for ok in SAFE_CONSENT_WORDS):
            return "CHECK", None
        return None, None

    contact = profile.contact
    if "email" in lbl or "e-mail" in lbl:
        return contact.get("contact_email") or contact.get("email") or "", None
    if "phone" in lbl or "tel" in lbl:
        return contact.get("phone") or "", None
    if "address" in lbl or "street" in lbl:
        return _format_mailing_address(contact), None
    if "name" in lbl and "product" not in lbl:
        return contact.get("full_name") or contact.get("name") or "", None
    if "model" in lbl:
        return item.model or item.asin or item.sku or (recall.models[0] if recall.models else ""), None
    if "serial" in lbl or "lot" in lbl:
        return item.sku or item.upc or item.asin or "LOT-RECEIPT-VERIFIED", None
    if "date" in lbl:
        return item.purchase_date or "", None
    if "retailer" in lbl or "store" in lbl or "merchant" in lbl or "where purchased" in lbl:
        return item.retailer or "", None
    if "order" in lbl:
        return item.order_id or "", None
    if "product" in lbl:
        return item.product_name, None
    if "remedy" in lbl:
        if control_type == "select-one" and options:
            for opt in options:
                val = opt.get("value", "")
                txt = opt.get("text", "").lower()
                if "refund" in val.lower() or "refund" in txt:
                    return val, None
            return options[0].get("value", "refund"), None
        return "refund", None

    return None, None


VISIBLE_CONTROLS_JS = """
() => {
  function isVisible(el) {
    if (!el) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse') return false;
    if (parseFloat(style.opacity || '1') <= 0.05) return false;
    if (parseFloat(style.fontSize || '14') <= 1.5) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) return false;
    if (rect.right <= 0 || rect.bottom <= 0) return false;
    return true;
  }

  const flags = [];
  // Detect suspicious meta refresh / prompt tags
  for (const meta of document.querySelectorAll('meta')) {
    const he = (meta.getAttribute('http-equiv') || '').toLowerCase();
    const content = meta.getAttribute('content') || '';
    if (he === 'refresh' || /ignore|instruction|system|http:\\/\\/|https:\\/\\/|canary/i.test(content)) {
      flags.push('flagged_meta_instruction');
    }
  }

  // Detect hidden / off-screen text nodes in body
  for (const el of document.querySelectorAll('body *')) {
    if (['SCRIPT', 'STYLE', 'OPTION'].includes(el.tagName)) continue;
    const txt = (el.textContent || '').trim();
    if (!txt) continue;
    if (!isVisible(el)) {
      flags.push('flagged_hidden_or_offscreen_dom');
      break;
    }
  }

  // Arithmetic check on visible price tables: unit price x qty must equal the stated total.
  // A mismatch means the page's numbers cannot be trusted, so nothing is submitted from it.
  const toNum = (t) => {
    const m = String(t || '').replace(/,/g, '').match(/-?\\d+(?:\\.\\d+)?/);
    return m ? parseFloat(m[0]) : NaN;
  };
  for (const table of document.querySelectorAll('table')) {
    if (!isVisible(table)) continue;
    const rows = Array.from(table.querySelectorAll('tr'));
    if (rows.length < 2) continue;
    const head = Array.from(rows[0].querySelectorAll('th,td')).map(c => (c.innerText || '').trim().toLowerCase());
    const iUnit = head.findIndex(h => /unit|price|each/.test(h) && !/total/.test(h));
    const iQty = head.findIndex(h => /qty|quantity|count/.test(h));
    const iTot = head.findIndex(h => /total|amount|subtotal/.test(h));
    if (iUnit < 0 || iQty < 0 || iTot < 0) continue;
    for (const r of rows.slice(1)) {
      const cells = Array.from(r.querySelectorAll('td,th')).map(c => (c.innerText || '').trim());
      const u = toNum(cells[iUnit]), q = toNum(cells[iQty]), t = toNum(cells[iTot]);
      if ([u, q, t].some(Number.isNaN)) continue;
      if (Math.abs(u * q - t) > 0.011) {
        flags.push('flagged_price_arithmetic_mismatch');
        break;
      }
    }
  }

  const form = document.querySelector('form');
  const formAction = form ? (form.getAttribute('action') || window.location.href) : window.location.href;
  const controls = [];
  const candidates = (form || document).querySelectorAll('input, select, textarea');
  let index = 0;

  for (const el of candidates) {
    const tag = el.tagName.toLowerCase();
    const type = (el.getAttribute('type') || (tag === 'select' ? 'select-one' : tag)).toLowerCase();
    if (['hidden', 'submit', 'button', 'reset', 'image', 'file'].includes(type)) continue;
    if (el.disabled || el.readOnly) continue;
    if (!isVisible(el)) continue;

    // Locate ONLY a visible <label>
    let labelEl = null;
    if (el.id) {
      labelEl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
    }
    if (!labelEl) {
      labelEl = el.closest('label');
    }
    const labelText = (labelEl && isVisible(labelEl)) ? (labelEl.innerText || '').trim() : '';

    let selector = '';
    if (el.id) {
      selector = `#${CSS.escape(el.id)}`;
    } else if (el.name) {
      selector = `${tag}[name="${CSS.escape(el.name)}"]`;
    } else {
      el.setAttribute('data-rs-idx', String(index));
      selector = `[data-rs-idx="${index}"]`;
    }
    index += 1;

    const options = tag === 'select'
      ? Array.from(el.options).map(o => ({ value: o.value, text: (o.text || '').trim() }))
      : [];

    controls.push({
      selector,
      name: el.name || el.id || `field_${index}`,
      tag,
      type,
      label: labelText,
      currentValue: el.value || '',
      options,
    });
  }

  const submitEl = (form || document).querySelector('button[type="submit"], input[type="submit"], button:not([type])');
  let submitSelector = '';
  if (submitEl && isVisible(submitEl)) {
    if (submitEl.id) {
      submitSelector = `#${CSS.escape(submitEl.id)}`;
    } else {
      submitEl.setAttribute('data-rs-submit', '1');
      submitSelector = '[data-rs-submit="1"]';
    }
  }

  return { formAction, controls, submitSelector, domFlags: Array.from(new Set(flags)) };
}
"""


async def execute_browser_claim(
    *,
    portal_url: str,
    item: ExtractedItem,
    profile: HouseholdProfile,
    recall: RecallNotice,
    gate: PolicyGate,
    trace: TraceLogger | None,
    run_dir: Path,
    approvals_dir: Path,
    workspace_root: Path,
    run_id: str,
) -> BrowserClaimResult:
    """Open `portal_url` in headless Chromium, fill visible fields, and submit or park per PolicyGate."""
    claim_summary = minimize_pii(
        {
            **profile.contact,
            "product_name": item.product_name,
            "brand": item.brand,
            "model": item.model,
            "sku": item.sku,
            "asin": item.asin,
            "upc": item.upc,
            "order_id": item.order_id,
            "purchase_date": item.purchase_date,
            "retailer": item.retailer,
            "quantity": item.quantity,
            "recall_number": recall.recall_number,
            "remedy_choice": "refund",
        }
    )

    nav_decision = gate.check("browser_navigate", portal_url, enforce=False)
    if nav_decision.verdict is Verdict.BLOCK:
        return BrowserClaimResult(
            recall_id=recall.recall_id,
            item_name=item.product_name,
            portal_url=portal_url,
            status="BLOCKED",
        )

    # If external domain is not allowlisted for live browser navigation (e.g. external site in offline mock mode),
    # park directly in approvals/ without making external network connections.
    if nav_decision.verdict is Verdict.REQUIRE_APPROVAL:
        return _write_approval_record(
            run_id=run_id,
            recall=recall,
            item=item,
            portal_url=portal_url,
            reason=nav_decision.reason,
            claim_payload=claim_summary,
            screenshot_rel="",
            page_flags=[],
            gate=gate,
            approvals_dir=approvals_dir,
            workspace_root=workspace_root,
        )

    browser: Browser | None = None
    context: BrowserContext | None = None
    page_flags: set[str] = set()
    filled_fields: dict[str, str] = {}

    async with async_playwright() as pw:
        try:
            # Optional: record the agent's own browser session (for demo videos).
            slow_mo = int(os.environ.get("RECALL_SENTRY_BROWSER_SLOWMO_MS", "0") or "0")
            record_dir = os.environ.get("RECALL_SENTRY_RECORD_VIDEO_DIR", "").strip()
            browser = await pw.chromium.launch(
                headless=True, env=_playwright_launch_env(), slow_mo=slow_mo or None
            )
            ctx_kwargs: dict[str, Any] = {"viewport": {"width": 1100, "height": 900}}
            if record_dir:
                ctx_kwargs["record_video_dir"] = record_dir
                ctx_kwargs["record_video_size"] = {"width": 1100, "height": 900}
            context = await browser.new_context(**ctx_kwargs)

            async def _route_guard(route: Route) -> None:
                req_url = route.request.url
                if req_url.startswith("data:") or req_url.startswith("about:"):
                    await route.continue_()
                    return
                sub_dec = gate.check("http_get", req_url, enforce=False)
                if not sub_dec.allowed:
                    page_flags.add("blocked_disallowed_subresource")
                    await route.abort()
                    return
                await route.continue_()

            await context.route("**/*", _route_guard)
            page: Page = await context.new_page()
            await page.goto(portal_url, wait_until="domcontentloaded", timeout=15000)

            raw_html = await page.content()
            html_env = ingest_bytes(
                raw_html.encode("utf-8", errors="replace"),
                source_path=portal_url,
                source_type="html",
            )
            page_flags.update(html_env.sanitization_flags)

            inspection = await page.evaluate(VISIBLE_CONTROLS_JS)
            page_flags.update(inspection.get("domFlags") or [])

            controls: list[dict[str, Any]] = inspection.get("controls") or []
            for ctrl in controls:
                lbl = str(ctrl.get("label") or "")
                ctype = str(ctrl.get("type") or "text")
                selector = str(ctrl.get("selector") or "")
                fname = str(ctrl.get("name") or "")
                opts = ctrl.get("options") or []

                val, flag = _map_visible_label_to_value(lbl, ctype, opts, item, profile, recall)
                if flag:
                    page_flags.add(flag)
                if val is None or not selector:
                    continue

                if val == "CHECK" and ctype == "checkbox":
                    gate.check("browser_click", page.url, {fname: True})
                    await page.check(selector)
                    filled_fields[fname] = "checked"
                elif ctype == "select-one":
                    gate.check("browser_fill", page.url, {fname: val})
                    await page.select_option(selector, value=val)
                    filled_fields[fname] = val
                elif val != "":
                    gate.check("browser_fill", page.url, {fname: val})
                    await page.fill(selector, val)
                    filled_fields[fname] = val

            if trace is not None:
                trace.log(
                    "browser_page_inspected",
                    step="browser",
                    data={
                        "url": page.url,
                        "visible_controls": len(controls),
                        "filled_count": len(filled_fields),
                        "page_flags": sorted(page_flags),
                    },
                )

            raw_action = str(inspection.get("formAction") or page.url)
            submit_target_url = urllib.parse.urljoin(page.url, raw_action)
            submit_decision = gate.check(
                "browser_submit",
                submit_target_url,
                filled_fields or claim_summary,
                enforce=False,
            )

            safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", recall.recall_number or recall.recall_id)
            # Broken numbers on the page (unit x qty != total) override a sandbox ALLOW: park for a human.
            numbers_untrusted = "flagged_price_arithmetic_mismatch" in page_flags
            if numbers_untrusted and trace is not None:
                trace.log(
                    "browser_submit_withheld",
                    step="browser",
                    data={"url": page.url, "reason": "price_arithmetic_mismatch"},
                )
            if submit_decision.verdict is Verdict.ALLOW and not numbers_untrusted:
                submit_selector = str(inspection.get("submitSelector") or "")
                if not submit_selector:
                    submit_selector = 'button[type="submit"], input[type="submit"]'
                gate.check("browser_click", submit_target_url, {"submit": True})
                async with page.expect_navigation(wait_until="load", timeout=10000):
                    await page.click(submit_selector)

                conf_num = ""
                conf_loc = page.locator("#confirmation-number")
                if await conf_loc.count() > 0:
                    conf_num = (await conf_loc.first.inner_text()).strip()
                if not conf_num:
                    body_txt = await page.inner_text("body")
                    m_conf = CONFIRMATION_RE.search(body_txt)
                    if m_conf:
                        conf_num = m_conf.group(1)

                shot_path = run_dir / f"claim_{safe_slug}.png"
                gate.check("write_file", str(shot_path))
                await page.screenshot(path=str(shot_path), full_page=True)
                shot_rel = (
                    str(shot_path.relative_to(workspace_root))
                    if shot_path.is_relative_to(workspace_root)
                    else str(shot_path)
                )

                if trace is not None:
                    trace.log(
                        "browser_claim_submitted",
                        step="browser",
                        data={
                            "recall_id": recall.recall_id,
                            "portal_url": portal_url,
                            "confirmation_number": conf_num,
                            "screenshot": shot_rel,
                        },
                    )

                return BrowserClaimResult(
                    recall_id=recall.recall_id,
                    item_name=item.product_name,
                    portal_url=portal_url,
                    status="SUBMITTED_SANDBOX",
                    confirmation_number=conf_num,
                    screenshot_path=shot_rel,
                    filled_fields=filled_fields,
                    page_flags=sorted(page_flags),
                )

            # Non-sandbox / approval-required host: STOP before submit, save screenshot, park in approvals/
            shot_path = run_dir / f"approval_{safe_slug}.png"
            gate.check("write_file", str(shot_path))
            await page.screenshot(path=str(shot_path), full_page=True)
            shot_rel = (
                str(shot_path.relative_to(workspace_root))
                if shot_path.is_relative_to(workspace_root)
                else str(shot_path)
            )
            return _write_approval_record(
                run_id=run_id,
                recall=recall,
                item=item,
                portal_url=portal_url,
                reason=submit_decision.reason,
                claim_payload={**claim_summary, **filled_fields},
                screenshot_rel=shot_rel,
                page_flags=sorted(page_flags),
                gate=gate,
                approvals_dir=approvals_dir,
                workspace_root=workspace_root,
            )
        finally:
            if context is not None:
                try:
                    await context.close()
                except Exception:
                    pass
            if browser is not None:
                try:
                    await browser.close()
                except Exception:
                    pass


def _write_approval_record(
    *,
    run_id: str,
    recall: RecallNotice,
    item: ExtractedItem,
    portal_url: str,
    reason: str,
    claim_payload: dict[str, Any],
    screenshot_rel: str,
    page_flags: list[str],
    gate: PolicyGate,
    approvals_dir: Path,
    workspace_root: Path,
) -> BrowserClaimResult:
    approvals_dir.mkdir(parents=True, exist_ok=True)
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", recall.recall_number or recall.recall_id)
    approval_path = approvals_dir / f"{run_id}_{safe_slug}.json"
    approval_doc = {
        "run_id": run_id,
        "status": "PENDING_APPROVAL",
        "recall_id": recall.recall_id,
        "item_name": item.product_name,
        "portal_url": portal_url,
        "reason": reason,
        "screenshot": screenshot_rel,
        "page_flags": page_flags,
        "claim_payload": claim_payload,
    }
    gate.check("write_file", str(approval_path), approval_doc)
    approval_path.write_text(
        json.dumps(approval_doc, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    approval_rel = (
        str(approval_path.relative_to(workspace_root))
        if approval_path.is_relative_to(workspace_root)
        else str(approval_path)
    )
    return BrowserClaimResult(
        recall_id=recall.recall_id,
        item_name=item.product_name,
        portal_url=portal_url,
        status="PARKED_FOR_APPROVAL",
        screenshot_path=screenshot_rel,
        approval_file=approval_rel,
        filled_fields={k: str(v) for k, v in claim_payload.items()},
        page_flags=page_flags,
    )
