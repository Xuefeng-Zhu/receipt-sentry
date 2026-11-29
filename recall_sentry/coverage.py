"""Receipt money & deadlines: return windows, warranty end dates, price protection, trial renewals.

Everything here is deterministic. Terms come from a local terms table
(`fixtures/coverage_terms.json`, sample values) and are always shown as
estimates the user should check. Prices read from a store page are untrusted
input: the agent only compares them, and a price-adjustment claim never
carries an amount (the store computes the refund from its own order record).
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from recall_sentry.extract import ExtractedItem

TRIAL_RE = re.compile(r"\b(free trial|trial|subscription|membership|auto-?renew)", re.I)
RENEW_RE = re.compile(
    r"renews?\s+(?:on\s+)?(\d{4}-\d{2}-\d{2})"
    r"(?:,?\s*(?:then|at)\s+\$?(\d+(?:\.\d{2})?)\s*(?:/|per)\s*(mo|month|yr|year))?",
    re.I,
)
PRICE_RE = re.compile(r"\$\s?(\d{1,5}(?:,\d{3})*(?:\.\d{2}))")


def _day(raw: str) -> date | None:
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", raw or "")
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _add_months(d: date, months: int) -> date:
    y, m = divmod(d.month - 1 + months, 12)
    y += d.year
    m += 1
    for day in (d.day, 30, 29, 28):
        try:
            return date(y, m, day)
        except ValueError:
            continue
    return date(y, m, 28)


@dataclass(slots=True)
class CoverageEntry:
    kind: str  # RETURN | WARRANTY | PRICE_PROTECTION | TRIAL
    item_name: str
    retailer: str
    deadline: str  # ISO date, "" when open-ended
    days_left: int | None
    detail: str
    urgent: bool = False
    sku: str = ""
    order_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class CoverageReport:
    entries: list[CoverageEntry] = field(default_factory=list)
    trials: list[CoverageEntry] = field(default_factory=list)

    def upcoming(self) -> list[CoverageEntry]:
        rows = [e for e in self.entries + self.trials if e.days_left is not None and e.days_left >= 0]
        return sorted(rows, key=lambda e: e.days_left)


def load_terms(fixtures_dir: Path) -> dict[str, Any]:
    path = fixtures_dir / "coverage_terms.json"
    if not path.is_file():
        return {"retailers": {}, "brands": {}, "remind_within_days": 30}
    return json.loads(path.read_text(encoding="utf-8"))


def is_trial_item(item: ExtractedItem) -> bool:
    return bool(TRIAL_RE.search(item.product_name))


def compute_coverage(items: list[ExtractedItem], terms: dict[str, Any], today: date) -> CoverageReport:
    report = CoverageReport()
    remind = int(terms.get("remind_within_days") or 30)
    retailers = {k.lower(): v for k, v in (terms.get("retailers") or {}).items()}
    brands = {k.lower(): v for k, v in (terms.get("brands") or {}).items()}

    for it in items:
        bought = _day(it.purchase_date)
        r_terms = retailers.get(it.retailer.strip().lower(), {})
        b_terms = brands.get(it.brand.strip().lower(), {})

        if is_trial_item(it):
            m = RENEW_RE.search(it.product_name)
            renew = _day(m.group(1)) if m else None
            price = f"${m.group(2)}/{'month' if (m.group(3) or '').lower().startswith('mo') else 'year'}" if m and m.group(2) else "a paid plan"
            if renew:
                left = (renew - today).days
                report.trials.append(
                    CoverageEntry(
                        kind="TRIAL", item_name=it.product_name, retailer=it.retailer,
                        deadline=renew.isoformat(), days_left=left,
                        detail=f"Trial turns into {price} on {renew.isoformat()}. Cancel before then if you don't want it.",
                        urgent=0 <= left <= remind, sku=it.sku, order_id=it.order_id,
                    )
                )
            continue  # a subscription has no return window or warranty

        if not bought:
            continue

        rd = r_terms.get("return_days")
        if isinstance(rd, int):
            end = bought + timedelta(days=rd)
            left = (end - today).days
            report.entries.append(
                CoverageEntry(
                    kind="RETURN", item_name=it.product_name, retailer=it.retailer,
                    deadline=end.isoformat(), days_left=left,
                    detail=f"Return window about {rd} days from purchase (sample terms; check {it.retailer}).",
                    urgent=0 <= left <= remind, sku=it.sku, order_id=it.order_id,
                )
            )
        elif r_terms.get("return_note"):
            report.entries.append(
                CoverageEntry(kind="RETURN", item_name=it.product_name, retailer=it.retailer, deadline="",
                              days_left=None, detail=str(r_terms["return_note"]), sku=it.sku, order_id=it.order_id)
            )

        pp = r_terms.get("price_protection_days")
        if isinstance(pp, int):
            end = bought + timedelta(days=pp)
            left = (end - today).days
            report.entries.append(
                CoverageEntry(
                    kind="PRICE_PROTECTION", item_name=it.product_name, retailer=it.retailer,
                    deadline=end.isoformat(), days_left=left,
                    detail=f"Price protection for {pp} days: if the price drops, the store refunds the difference.",
                    urgent=0 <= left <= remind, sku=it.sku, order_id=it.order_id,
                )
            )

        wm = b_terms.get("warranty_months")
        if isinstance(wm, int):
            end = _add_months(bought, wm)
            left = (end - today).days
            report.entries.append(
                CoverageEntry(
                    kind="WARRANTY", item_name=it.product_name, retailer=it.retailer,
                    deadline=end.isoformat(), days_left=left,
                    detail=f"Maker warranty about {wm} months (sample terms; check {it.brand}). Keep this receipt.",
                    urgent=0 <= left <= remind, sku=it.sku, order_id=it.order_id,
                )
            )
        elif b_terms.get("warranty_note"):
            report.entries.append(
                CoverageEntry(kind="WARRANTY", item_name=it.product_name, retailer=it.retailer, deadline="",
                              days_left=None, detail=str(b_terms["warranty_note"]), sku=it.sku, order_id=it.order_id)
            )
    return report


def read_visible_price(page_text: str) -> float | None:
    """Pick the current price from a store page's visible text (first $ amount after 'Price')."""
    idx = page_text.lower().find("price")
    hay = page_text[idx:] if idx >= 0 else page_text
    m = PRICE_RE.search(hay)
    if not m:
        return None
    try:
        return float(m.group(1).replace(",", ""))
    except ValueError:
        return None
