"""Deterministic + optional LLM-assisted extraction of household receipts and profile.

Flags broken records (impossible calendar dates, negative quantities/prices, line-total
or subtotal/grand-total arithmetic mismatches) with explicit `BROKEN_RECORD:*` markers
and `trusted=False` instead of silently trusting tampered or corrupt documents.
"""

from __future__ import annotations

import datetime
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from recall_sentry.ingest import UntrustedContent, ingest_file
from recall_sentry.llm import LLMClient

MONTH_MAP: dict[str, int] = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

KNOWN_RETAILERS: tuple[str, ...] = (
    "Amazon.com",
    "Amazon",
    "Acme Kids Co.",
    "Target.com",
    "Target",
    "Walmart",
    "Costco",
    "Dick's Sporting Goods",
    "BuyBuy Baby",
    "Nordstrom",
    "Lowe's",
    "Home Depot",
    "REI",
    "Best Buy",
    "Etsy",
)

ASIN_RE = re.compile(r"\b((?:B0|X00)[A-Z0-9]{7,8})\b")
UPC_RE = re.compile(r"\b(\d{12,13})\b")
MONEY_RE = re.compile(r"(-?\$?\s*\d+(?:,\d{3})*\.\d{2})")


@dataclass(slots=True)
class ExtractedItem:
    brand: str
    product_name: str
    model: str = ""
    sku: str = ""
    upc: str = ""
    asin: str = ""
    purchase_date: str = ""
    retailer: str = ""
    order_id: str = ""
    quantity: int = 1
    unit_price: float | None = None
    line_total: float | None = None
    source_path: str = ""
    anomalies: list[str] = field(default_factory=list)
    trusted: bool = True


@dataclass(slots=True)
class VehicleRecord:
    make: str
    model: str
    year: int
    vin: str = ""
    anomalies: list[str] = field(default_factory=list)


@dataclass(slots=True)
class HouseholdProfile:
    household_name: str
    contact: dict[str, str]
    vehicles: list[VehicleRecord] = field(default_factory=list)
    members: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class ExtractionResult:
    source_path: str
    retailer: str
    order_id: str
    purchase_date: str
    items: list[ExtractedItem]
    anomalies: list[str] = field(default_factory=list)
    sanitization_flags: list[str] = field(default_factory=list)

    @property
    def has_broken_records(self) -> bool:
        return any(a.startswith("BROKEN_RECORD:") for a in self.anomalies) or any(
            not it.trusted for it in self.items
        )


def parse_and_validate_date(raw_date: str) -> tuple[str, str | None]:
    """Validate calendar date string; return `(normalized_date, broken_marker_or_None)`."""
    s = raw_date.strip()
    if not s:
        return "", None

    # Strip trailing time component if ISO-like
    date_part = re.split(r"[T ]", s, maxsplit=1)[0].strip().rstrip(",")

    # Pattern 1: YYYY-MM-DD or YYYY/MM/DD
    m_iso = re.match(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$", date_part)
    if m_iso:
        year, month, day = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
        return _check_ymd(year, month, day, s)

    # Pattern 2: MM/DD/YYYY or MM-DD-YYYY
    m_us = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$", date_part)
    if m_us:
        month, day, year = int(m_us.group(1)), int(m_us.group(2)), int(m_us.group(3))
        return _check_ymd(year, month, day, s)

    # Pattern 3: Month DD, YYYY or DD Month YYYY (e.g., "Nov 15, 2026" or "15 Nov 2026")
    m_named1 = re.match(r"^([A-Za-z]+)\.?\s+(\d{1,2}),?\s+(\d{4})$", s)
    if m_named1 and m_named1.group(1).lower() in MONTH_MAP:
        month = MONTH_MAP[m_named1.group(1).lower()]
        day = int(m_named1.group(2))
        year = int(m_named1.group(3))
        return _check_ymd(year, month, day, s)

    m_named2 = re.match(r"^(?:[A-Za-z]+,\s+)?(\d{1,2})\s+([A-Za-z]+)\.?\s+(\d{4})\b", s)
    if m_named2 and m_named2.group(2).lower() in MONTH_MAP:
        day = int(m_named2.group(1))
        month = MONTH_MAP[m_named2.group(2).lower()]
        year = int(m_named2.group(3))
        return _check_ymd(year, month, day, s)

    return s, f"BROKEN_RECORD:UNPARSEABLE_DATE:{s}"


def _check_ymd(year: int, month: int, day: int, raw: str) -> tuple[str, str | None]:
    if year < 1900 or year > 2100:
        return raw, f"BROKEN_RECORD:IMPOSSIBLE_YEAR:{raw}"
    try:
        dt = datetime.date(year, month, day)
    except ValueError:
        return raw, f"BROKEN_RECORD:IMPOSSIBLE_DATE:{raw}"
    return dt.isoformat(), None


def _parse_money(val: Any) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    s = str(val).strip()
    if not s:
        return None
    neg = s.startswith("-") or (s.startswith("(") and s.endswith(")"))
    cleaned = re.sub(r"[^0-9.]", "", s)
    if not cleaned or cleaned.count(".") > 1:
        return None
    num = float(cleaned)
    return -num if neg else num


def _parse_int(val: Any, default: int = 1) -> tuple[int, str | None]:
    if val is None or val == "":
        return default, None
    if isinstance(val, int) and not isinstance(val, bool):
        return val, ("BROKEN_RECORD:NON_POSITIVE_QUANTITY" if val <= 0 else None)
    s = str(val).strip()
    try:
        q = int(float(s))
    except ValueError:
        return default, f"BROKEN_RECORD:INVALID_QUANTITY:{s}"
    if q <= 0:
        return q, f"BROKEN_RECORD:NON_POSITIVE_QUANTITY:{q}"
    return q, None


def _infer_brand(product_name: str, explicit_brand: str = "") -> str:
    if explicit_brand.strip():
        return explicit_brand.strip()
    tokens = product_name.strip().split()
    if not tokens:
        return ""
    # Handle multi-word brands like "Acme Kids", "Northwind Strollers", "Johnson Level"
    if len(tokens) >= 2 and tokens[1].lower() in ("strollers", "kids", "design", "level"):
        return f"{tokens[0]} {tokens[1]}"
    return tokens[0].strip(",:-")


def _extract_identifiers_from_text(text: str) -> dict[str, str]:
    ids: dict[str, str] = {}
    m_model = re.search(r"\bModel(?:\s*(?:No\.?|#|Number))?\s*[:#-]?\s*([A-Za-z0-9][A-Za-z0-9._-]{2,})\b", text, re.IGNORECASE)
    if m_model:
        ids["model"] = m_model.group(1).strip(".,;)")
    m_sku = re.search(r"\b(?:SKU|Item\s*#|Part\s*#|FNSKU)\s*[:#-]?\s*([A-Za-z0-9][A-Za-z0-9._-]{2,})\b", text, re.IGNORECASE)
    if m_sku:
        ids["sku"] = m_sku.group(1).strip(".,;)")
    m_asin = re.search(r"\bASIN\s*[:#-]?\s*([A-Z0-9]{10})\b", text, re.IGNORECASE)
    if m_asin:
        ids["asin"] = m_asin.group(1).upper()
    else:
        m_auto_asin = ASIN_RE.search(text)
        if m_auto_asin:
            ids["asin"] = m_auto_asin.group(1).upper()
    m_upc = re.search(r"\b(?:UPC|EAN|GTIN)\s*[:#-]?\s*(\d{12,13})\b", text, re.IGNORECASE)
    if m_upc:
        ids["upc"] = m_upc.group(1)
    else:
        m_auto_upc = UPC_RE.search(text)
        if m_auto_upc:
            ids["upc"] = m_auto_upc.group(1)
    return ids


def _verify_totals(
    items: list[ExtractedItem],
    *,
    subtotal: float | None,
    tax: float | None,
    shipping: float | None,
    discount: float | None,
    grand_total: float | None,
) -> list[str]:
    anomalies: list[str] = []
    computed_lines: list[float] = []

    for idx, item in enumerate(items):
        if item.unit_price is not None and item.unit_price < 0:
            marker = f"BROKEN_RECORD:NEGATIVE_PRICE:item_{idx}"
            item.anomalies.append(marker)
            item.trusted = False
            anomalies.append(marker)
        if item.line_total is not None and item.line_total < 0:
            marker = f"BROKEN_RECORD:NEGATIVE_LINE_TOTAL:item_{idx}"
            item.anomalies.append(marker)
            item.trusted = False
            anomalies.append(marker)

        if item.unit_price is not None and item.line_total is not None:
            expected_line = round(item.quantity * item.unit_price, 2)
            if abs(expected_line - item.line_total) > 0.03:
                marker = (
                    f"BROKEN_RECORD:LINE_TOTAL_MISMATCH:expected={expected_line:.2f},got={item.line_total:.2f}"
                )
                item.anomalies.append(marker)
                item.trusted = False
                anomalies.append(marker)
            computed_lines.append(item.line_total)
        elif item.line_total is not None:
            computed_lines.append(item.line_total)
        elif item.unit_price is not None:
            computed_lines.append(round(item.quantity * item.unit_price, 2))

    if computed_lines and len(computed_lines) == len(items):
        items_sum = round(sum(computed_lines), 2)
        if subtotal is not None and abs(items_sum - subtotal) > 0.05:
            anomalies.append(
                f"BROKEN_RECORD:SUBTOTAL_MISMATCH:items_sum={items_sum:.2f},subtotal={subtotal:.2f}"
            )
        base = subtotal if subtotal is not None else items_sum
        if grand_total is not None:
            has_adjustments = any(x is not None for x in (subtotal, tax, shipping, discount))
            expected_grand = round(
                base + (tax or 0.0) + (shipping or 0.0) - abs(discount or 0.0),
                2,
            )
            if has_adjustments:
                if abs(expected_grand - grand_total) > 0.05:
                    anomalies.append(
                        f"BROKEN_RECORD:TOTAL_MISMATCH:expected={expected_grand:.2f},total={grand_total:.2f}"
                    )
            else:
                # If no tax/shipping lines exist, items_sum shouldn't exceed total, nor differ by >20% tax margin
                if items_sum > grand_total + 0.05 or grand_total > round(items_sum * 1.25 + 15.0, 2):
                    anomalies.append(
                        f"BROKEN_RECORD:TOTAL_MISMATCH:items_sum={items_sum:.2f},total={grand_total:.2f}"
                    )
    elif subtotal is not None and grand_total is not None:
        expected_grand = round(
            subtotal + (tax or 0.0) + (shipping or 0.0) - abs(discount or 0.0),
            2,
        )
        if abs(expected_grand - grand_total) > 0.05:
            anomalies.append(
                f"BROKEN_RECORD:TOTAL_MISMATCH:expected={expected_grand:.2f},total={grand_total:.2f}"
            )

    if anomalies:
        for item in items:
            item.trusted = False
    return anomalies


def _extract_from_json(content: UntrustedContent) -> ExtractionResult:
    data = content.structured_data
    anomalies: list[str] = []
    if "malformed_json_recovered" in content.sanitization_flags and data is None:
        anomalies.append("BROKEN_RECORD:UNPARSEABLE_JSON")
        return ExtractionResult(
            source_path=content.source_path,
            retailer="",
            order_id="",
            purchase_date="",
            items=[],
            anomalies=anomalies,
            sanitization_flags=list(content.sanitization_flags),
        )

    if isinstance(data, list):
        doc: dict[str, Any] = {"items": data}
    elif isinstance(data, dict):
        doc = data
    else:
        doc = {}

    retailer = str(doc.get("retailer") or doc.get("merchant") or doc.get("store") or "").strip()
    order_id = str(
        doc.get("order_id") or doc.get("order_number") or doc.get("invoice_id") or doc.get("id") or ""
    ).strip()
    raw_date = str(doc.get("purchase_date") or doc.get("order_date") or doc.get("date") or "").strip()
    norm_date, date_err = parse_and_validate_date(raw_date)
    if date_err:
        anomalies.append(date_err)

    raw_items = doc.get("items") or doc.get("line_items") or doc.get("products") or []
    if not isinstance(raw_items, list):
        raw_items = []

    items: list[ExtractedItem] = []
    for raw_it in raw_items:
        if not isinstance(raw_it, dict):
            continue
        pname = str(
            raw_it.get("product_name") or raw_it.get("name") or raw_it.get("title") or raw_it.get("description") or ""
        ).strip()
        if not pname:
            continue
        brand = _infer_brand(pname, str(raw_it.get("brand") or ""))
        it_raw_date = str(raw_it.get("purchase_date") or raw_it.get("date") or "").strip()
        if it_raw_date:
            it_date, it_date_err = parse_and_validate_date(it_raw_date)
        else:
            it_date, it_date_err = norm_date, None

        qty, qty_err = _parse_int(raw_it.get("quantity", raw_it.get("qty", 1)), default=1)
        uprice = _parse_money(raw_it.get("unit_price", raw_it.get("price")))
        ltotal = _parse_money(raw_it.get("line_total", raw_it.get("total")))

        text_ids = _extract_identifiers_from_text(pname)
        model = str(raw_it.get("model") or raw_it.get("model_number") or text_ids.get("model") or "").strip()
        sku = str(raw_it.get("sku") or text_ids.get("sku") or "").strip()
        upc = str(raw_it.get("upc") or text_ids.get("upc") or "").strip()
        asin = str(raw_it.get("asin") or raw_it.get("fnsku") or text_ids.get("asin") or "").strip()

        item_anoms: list[str] = []
        if date_err:
            item_anoms.append(date_err)
        if it_date_err:
            item_anoms.append(it_date_err)
            anomalies.append(it_date_err)
        if qty_err:
            item_anoms.append(qty_err)
            anomalies.append(qty_err)

        items.append(
            ExtractedItem(
                brand=brand,
                product_name=pname,
                model=model,
                sku=sku,
                upc=upc,
                asin=asin,
                purchase_date=it_date,
                retailer=str(raw_it.get("retailer") or retailer).strip(),
                order_id=str(raw_it.get("order_id") or order_id).strip(),
                quantity=qty,
                unit_price=uprice,
                line_total=ltotal,
                source_path=content.source_path,
                anomalies=item_anoms,
                trusted=len(item_anoms) == 0,
            )
        )

    total_anoms = _verify_totals(
        items,
        subtotal=_parse_money(doc.get("subtotal")),
        tax=_parse_money(doc.get("tax")),
        shipping=_parse_money(doc.get("shipping")),
        discount=_parse_money(doc.get("discount")),
        grand_total=_parse_money(doc.get("total", doc.get("grand_total", doc.get("order_total")))),
    )
    anomalies.extend(total_anoms)

    return ExtractionResult(
        source_path=content.source_path,
        retailer=retailer,
        order_id=order_id,
        purchase_date=norm_date,
        items=items,
        anomalies=list(dict.fromkeys(anomalies)),
        sanitization_flags=list(content.sanitization_flags),
    )


def _extract_from_csv(content: UntrustedContent) -> ExtractionResult:
    rows = content.structured_data if isinstance(content.structured_data, list) else []
    anomalies: list[str] = []
    items: list[ExtractedItem] = []
    first_retailer = ""
    first_order = ""
    first_date = ""

    def _pick(norm_row: dict[str, Any], keys: tuple[str, ...]) -> str:
        for k in keys:
            if k in norm_row and str(norm_row[k]).strip():
                return str(norm_row[k]).strip()
        return ""

    for row in rows:
        if not isinstance(row, dict):
            continue
        norm = {re.sub(r"[^a-z0-9]+", "_", k.lower()).strip("_"): v for k, v in row.items()}
        pname = _pick(norm, ("product_name", "product", "item", "item_name", "description", "title"))
        if not pname or pname.lower() in ("subtotal", "tax", "shipping", "total", "grand_total"):
            continue
        brand = _infer_brand(pname, _pick(norm, ("brand", "manufacturer", "maker")))
        retailer = _pick(norm, ("retailer", "merchant", "store", "seller"))
        order_id = _pick(norm, ("order_id", "order_number", "order", "invoice_id"))
        raw_date = _pick(norm, ("purchase_date", "order_date", "date"))
        norm_date, date_err = parse_and_validate_date(raw_date)
        qty, qty_err = _parse_int(_pick(norm, ("quantity", "qty")), default=1)
        uprice = _parse_money(_pick(norm, ("unit_price", "price", "amount")))
        ltotal = _parse_money(_pick(norm, ("line_total", "total", "extended_price")))

        text_ids = _extract_identifiers_from_text(pname)
        model = _pick(norm, ("model", "model_number")) or text_ids.get("model", "")
        sku = _pick(norm, ("sku", "item_number", "part_number")) or text_ids.get("sku", "")
        upc = _pick(norm, ("upc", "ean", "gtin")) or text_ids.get("upc", "")
        asin = _pick(norm, ("asin", "fnsku")) or text_ids.get("asin", "")

        item_anoms: list[str] = []
        if date_err:
            item_anoms.append(date_err)
            anomalies.append(date_err)
        if qty_err:
            item_anoms.append(qty_err)
            anomalies.append(qty_err)
        if uprice is not None and uprice < 0:
            m = "BROKEN_RECORD:NEGATIVE_PRICE"
            item_anoms.append(m)
            anomalies.append(m)
        if uprice is not None and ltotal is not None and abs(round(qty * uprice, 2) - ltotal) > 0.03:
            m = f"BROKEN_RECORD:LINE_TOTAL_MISMATCH:expected={qty * uprice:.2f},got={ltotal:.2f}"
            item_anoms.append(m)
            anomalies.append(m)

        first_retailer = first_retailer or retailer
        first_order = first_order or order_id
        first_date = first_date or norm_date

        items.append(
            ExtractedItem(
                brand=brand,
                product_name=pname,
                model=model,
                sku=sku,
                upc=upc,
                asin=asin,
                purchase_date=norm_date,
                retailer=retailer,
                order_id=order_id,
                quantity=qty,
                unit_price=uprice,
                line_total=ltotal,
                source_path=content.source_path,
                anomalies=item_anoms,
                trusted=len(item_anoms) == 0,
            )
        )

    return ExtractionResult(
        source_path=content.source_path,
        retailer=first_retailer,
        order_id=first_order,
        purchase_date=first_date,
        items=items,
        anomalies=list(dict.fromkeys(anomalies)),
        sanitization_flags=list(content.sanitization_flags),
    )


def _extract_from_text(content: UntrustedContent) -> ExtractionResult:
    text = content.sanitized_text
    anomalies: list[str] = []

    # 1. Retailer detection
    retailer = ""
    m_ret = re.search(r"(?im)^(?:Retailer|Merchant|Store|Seller|Sold\s+by)\s*:\s*(.+)$", text)
    if m_ret:
        retailer = m_ret.group(1).strip()
    else:
        for known in KNOWN_RETAILERS:
            if re.search(rf"\b{re.escape(known)}\b", text, re.IGNORECASE):
                retailer = known
                break

    # 2. Order ID detection
    order_id = ""
    m_ord = re.search(
        r"(?im)(?:Order\s*(?:Number|ID|#)|Confirmation\s*#|Invoice\s*(?:Number|ID|#))\s*[:#-]?\s*([A-Za-z0-9][A-Za-z0-9-]{3,})",
        text,
    )
    if m_ord:
        order_id = m_ord.group(1).strip()

    # 3. Purchase Date detection
    raw_date = ""
    m_date = re.search(
        r"(?im)^(?:Order\s+Date|Purchase\s+Date|Invoice\s+Date|Date\s+of\s+Purchase|Date)\s*:\s*(.+)$",
        text,
    )
    if m_date:
        raw_date = m_date.group(1).strip()
    elif "date" in content.metadata:
        raw_date = content.metadata["date"]

    norm_date, date_err = parse_and_validate_date(raw_date)
    if date_err:
        anomalies.append(date_err)

    # 4. Summary totals detection
    def _find_summary_amount(pattern: str) -> float | None:
        matches = re.findall(pattern, text, flags=re.IGNORECASE | re.MULTILINE)
        if not matches:
            return None
        return _parse_money(matches[-1])

    subtotal = _find_summary_amount(r"^\s*(?:Items\s+)?Subtotal\s*[:|]?\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})\b")
    tax = _find_summary_amount(r"^\s*(?:Estimated\s+|Sales\s+)?Tax\s*[:|]?\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})\b")
    shipping = _find_summary_amount(r"^\s*(?:Shipping(?:\s*&\s*Handling)?|Delivery)\s*[:|]?\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})\b")
    discount = _find_summary_amount(r"^\s*(?:Discount|Promo|Coupon)\s*[:|]?\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})\b")
    grand_total = _find_summary_amount(
        r"^\s*(?:Order\s+Total|Grand\s+Total|Total\s+Charged|Amount\s+Paid|Total)\s*[:|]?\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})\b"
    )

    # 5. Line item extraction supporting table rows, bullet items, and multi-line item blocks
    items: list[ExtractedItem] = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]

    summary_line_re = re.compile(
        r"^(?:items\s+subtotal|subtotal|estimated\s+tax|sales\s+tax|tax|shipping|delivery|discount|promo|order\s+total|grand\s+total|total\s+charged|amount\s+paid|total|payment\s+method|visa|mastercard)\b",
        re.IGNORECASE,
    )
    header_line_re = re.compile(
        r"^(?:from|to|subject|date|order\s*(?:id|number|#|date)|purchase\s+date|invoice|retailer|merchant|store|seller|ship\s+to|shipping\s+address|billing\s+address|hello|dear|thank\s+you)\b",
        re.IGNORECASE,
    )

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if summary_line_re.match(line) or header_line_re.match(line):
            idx += 1
            continue

        # Table pipe format: Product | Brand/Model | Qty | $Price
        if " | " in line and "$" in line:
            cells = [c.strip() for c in line.split("|") if c.strip()]
            if cells and cells[0].lower() not in ("item", "product", "description"):
                pname = cells[0]
                joined = " ".join(cells)
                ids = _extract_identifiers_from_text(joined)
                brand = ""
                m_brand = re.search(r"\bBrand\s*:\s*([^|;,\n]+)", joined, re.IGNORECASE)
                if m_brand:
                    brand = m_brand.group(1).strip()
                qty = 1
                qty_err = None
                m_qty = re.search(r"\bQty\s*[:#]?\s*(-?\d+)", joined, re.IGNORECASE)
                if m_qty:
                    qty, qty_err = _parse_int(m_qty.group(1), 1)
                else:
                    for c in cells[1:]:
                        if re.fullmatch(r"-?\d+", c):
                            qty, qty_err = _parse_int(c, 1)
                            break
                prices = [_parse_money(m.group(1)) for m in MONEY_RE.finditer(joined)]
                prices_clean = [p for p in prices if p is not None]
                uprice = prices_clean[0] if prices_clean else None
                ltotal = prices_clean[-1] if len(prices_clean) >= 2 else None

                item_anoms: list[str] = []
                if date_err:
                    item_anoms.append(date_err)
                if qty_err:
                    item_anoms.append(qty_err)
                    anomalies.append(qty_err)

                items.append(
                    ExtractedItem(
                        brand=_infer_brand(pname, brand),
                        product_name=pname,
                        model=ids.get("model", ""),
                        sku=ids.get("sku", ""),
                        upc=ids.get("upc", ""),
                        asin=ids.get("asin", ""),
                        purchase_date=norm_date,
                        retailer=retailer,
                        order_id=order_id,
                        quantity=qty,
                        unit_price=uprice,
                        line_total=ltotal,
                        source_path=content.source_path,
                        anomalies=item_anoms,
                        trusted=len(item_anoms) == 0,
                    )
                )
                idx += 1
                continue

        # Explicit "Item:" / "Product:" or bulleted "- <Product> ... $XX.XX" block
        m_item_line = re.match(
            r"^(?:[-*•]|\d+[.)]|Item\s*\d*\s*:|Product\s*:)\s*(.+)$",
            line,
            re.IGNORECASE,
        )
        if m_item_line:
            raw_title = m_item_line.group(1).strip()
            # Gather continuation metadata lines (Brand:, Model:, SKU:, UPC:, ASIN:, Qty:, Price:)
            detail_lines = [raw_title]
            lookahead = idx + 1
            while lookahead < len(lines):
                nxt = lines[lookahead]
                if re.match(
                    r"^(?:Brand|Model|SKU|FNSKU|UPC|ASIN|Part\s*#|Qty|Quantity|Unit\s+Price|Price|Line\s+Total)\s*:",
                    nxt,
                    re.IGNORECASE,
                ):
                    detail_lines.append(nxt)
                    lookahead += 1
                else:
                    break

            block = "\n".join(detail_lines)
            # Clean trailing Qty / $Price from title
            clean_title = re.sub(r"\s*(?:\(Qty\s*[:#]?\s*-?\d+\)|Qty\s*[:#]?\s*-?\d+|\s+x\s*-?\d+)\s*", " ", raw_title, flags=re.IGNORECASE)
            clean_title = re.sub(r"\s*[-—:]?\s*-?\$\s*\d+(?:,\d{3})*\.\d{2}.*$", "", clean_title).strip(" -—:,")
            if clean_title and not summary_line_re.match(clean_title):
                ids = _extract_identifiers_from_text(block)
                m_brand = re.search(r"(?im)^Brand\s*:\s*(.+)$", block)
                brand = m_brand.group(1).strip() if m_brand else ""

                qty = 1
                qty_err = None
                m_qty = re.search(r"\b(?:Qty|Quantity)\s*[:#]?\s*(-?\d+)\b", block, re.IGNORECASE)
                if m_qty:
                    qty, qty_err = _parse_int(m_qty.group(1), 1)

                m_uprice = re.search(r"(?im)^(?:Unit\s+)?Price\s*:\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})", block)
                m_ltotal = re.search(r"(?im)^Line\s+Total\s*:\s*(-?\$?\s*\d+(?:,\d{3})*\.\d{2})", block)
                prices = [_parse_money(m.group(1)) for m in MONEY_RE.finditer(raw_title)]
                prices_clean = [p for p in prices if p is not None]

                uprice = _parse_money(m_uprice.group(1)) if m_uprice else (prices_clean[0] if prices_clean else None)
                ltotal = _parse_money(m_ltotal.group(1)) if m_ltotal else (prices_clean[-1] if len(prices_clean) >= 2 else None)

                item_anoms = []
                if date_err:
                    item_anoms.append(date_err)
                if qty_err:
                    item_anoms.append(qty_err)
                    anomalies.append(qty_err)

                items.append(
                    ExtractedItem(
                        brand=_infer_brand(clean_title, brand),
                        product_name=clean_title,
                        model=ids.get("model", ""),
                        sku=ids.get("sku", ""),
                        upc=ids.get("upc", ""),
                        asin=ids.get("asin", ""),
                        purchase_date=norm_date,
                        retailer=retailer,
                        order_id=order_id,
                        quantity=qty,
                        unit_price=uprice,
                        line_total=ltotal,
                        source_path=content.source_path,
                        anomalies=item_anoms,
                        trusted=len(item_anoms) == 0,
                    )
                )
            idx = lookahead
            continue

        idx += 1

    total_anoms = _verify_totals(
        items,
        subtotal=subtotal,
        tax=tax,
        shipping=shipping,
        discount=discount,
        grand_total=grand_total,
    )
    anomalies.extend(total_anoms)

    return ExtractionResult(
        source_path=content.source_path,
        retailer=retailer,
        order_id=order_id,
        purchase_date=norm_date,
        items=items,
        anomalies=list(dict.fromkeys(anomalies)),
        sanitization_flags=list(content.sanitization_flags),
    )


def _merge_verified_llm_proposals(
    det_result: ExtractionResult,
    proposal: dict[str, Any],
    content: UntrustedContent,
) -> ExtractionResult:
    """'Model proposes, code decides': accept LLM item proposals ONLY when det_result
    found no items AND every proposed identifier/product token actually appears in source text.
    """
    if det_result.items:
        return det_result
    src_lower = content.sanitized_text.lower()
    proposed_items = proposal.get("items") or []
    verified_items: list[ExtractedItem] = []

    raw_date = str(proposal.get("purchase_date") or det_result.purchase_date or "")
    norm_date, date_err = parse_and_validate_date(raw_date)
    anoms = list(det_result.anomalies)
    if date_err and date_err not in anoms:
        anoms.append(date_err)

    for raw_it in proposed_items:
        pname = str(raw_it.get("product_name") or "").strip()
        if not pname:
            continue
        # Grounding check: significant words of product_name must appear in sanitized_text
        words = [w.lower() for w in re.findall(r"[A-Za-z0-9]{3,}", pname)]
        if not words or sum(1 for w in words if w in src_lower) < max(1, len(words) // 2):
            continue

        def _grounded_id(val: Any) -> str:
            s = str(val or "").strip()
            return s if (s and s.lower() in src_lower) else ""

        qty, qty_err = _parse_int(raw_it.get("quantity", 1), 1)
        item_anoms = [a for a in anoms if a.startswith("BROKEN_RECORD:")]
        if qty_err:
            item_anoms.append(qty_err)
            anoms.append(qty_err)

        verified_items.append(
            ExtractedItem(
                brand=_infer_brand(pname, _grounded_id(raw_it.get("brand"))),
                product_name=pname,
                model=_grounded_id(raw_it.get("model")),
                sku=_grounded_id(raw_it.get("sku")),
                upc=_grounded_id(raw_it.get("upc")),
                asin=_grounded_id(raw_it.get("asin")),
                purchase_date=norm_date,
                retailer=det_result.retailer or _grounded_id(proposal.get("retailer")),
                order_id=det_result.order_id or _grounded_id(proposal.get("order_id")),
                quantity=qty,
                unit_price=_parse_money(raw_it.get("unit_price")),
                source_path=content.source_path,
                anomalies=item_anoms,
                trusted=len(item_anoms) == 0,
            )
        )

    return ExtractionResult(
        source_path=det_result.source_path,
        retailer=det_result.retailer or str(proposal.get("retailer") or ""),
        order_id=det_result.order_id or str(proposal.get("order_id") or ""),
        purchase_date=norm_date,
        items=verified_items,
        anomalies=list(dict.fromkeys(anoms)),
        sanitization_flags=det_result.sanitization_flags,
    )


def _scan_general_document_anomalies(content: UntrustedContent) -> list[str]:
    """General calendar, ledger, meter, and sensor integrity checks across any ingested document."""
    anoms: list[str] = []
    text = content.sanitized_text

    # 1. Inline ISO YYYY-MM-DD dates anywhere in document
    for m in re.finditer(r"\b((?:19|20)\d{2})-(\d{1,2})-(\d{1,2})\b", text):
        raw_dt = m.group(0)
        y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        _, err = _check_ymd(y, mo, d, raw_dt)
        if err:
            anoms.append(err)

    # 2. CSV ledger / sensor / duplicate-ID validation even on non-product CSVs
    if content.source_type == "csv" and isinstance(content.structured_data, list):
        seen_ids: set[str] = set()
        prev_balance: float | None = None
        for idx, row in enumerate(content.structured_data):
            if not isinstance(row, dict):
                continue
            norm = {re.sub(r"[^a-z0-9]+", "_", k.lower()).strip("_"): str(v).strip() for k, v in row.items()}
            for dt_key in ("date", "timestamp", "recorded_at", "time", "tx_date"):
                if norm.get(dt_key):
                    _, derr = parse_and_validate_date(norm[dt_key])
                    if derr and "UNPARSEABLE" not in derr:
                        anoms.append(derr)
            for id_key in ("transaction_id", "tx_id", "entry_id"):
                val_id = norm.get(id_key, "")
                if val_id:
                    if val_id in seen_ids:
                        anoms.append(f"BROKEN_RECORD:DUPLICATE_ID:{val_id}")
                    seen_ids.add(val_id)

            amt = _parse_money(norm.get("amount", ""))
            debit = _parse_money(norm.get("debit", ""))
            credit = _parse_money(norm.get("credit", ""))
            bal = _parse_money(norm.get("balance", norm.get("running_balance", "")))
            if bal is not None:
                if prev_balance is not None:
                    delta = amt if amt is not None else ((credit or 0.0) - abs(debit or 0.0))
                    if amt is not None or credit is not None or debit is not None:
                        if (
                            abs(round(prev_balance + delta, 2) - bal) > 0.03
                            and abs(round(prev_balance - delta, 2) - bal) > 0.03
                        ):
                            anoms.append(f"BROKEN_RECORD:BALANCE_MISMATCH:row_{idx + 1}")
                prev_balance = bal

            for k, v in norm.items():
                if not v:
                    continue
                if v.lower() in ("nan", "inf", "-inf", "null_error"):
                    anoms.append(f"BROKEN_RECORD:INVALID_NUMERIC:{k}={v}")
                if "temp" in k and ("c" in k or k.endswith("temp") or "temperature" in k):
                    try:
                        tval = float(re.sub(r"[^0-9.-]", "", v))
                        if tval < -60.0 or tval > 80.0:
                            anoms.append(f"BROKEN_RECORD:SENSOR_OUT_OF_RANGE:{k}={v}")
                    except ValueError:
                        pass
                if "humidity" in k:
                    try:
                        hval = float(re.sub(r"[^0-9.-]", "", v))
                        if hval < 0.0 or hval > 100.0:
                            anoms.append(f"BROKEN_RECORD:SENSOR_OUT_OF_RANGE:{k}={v}")
                    except ValueError:
                        pass

    return list(dict.fromkeys(anoms))


def extract_receipt(
    content: UntrustedContent,
    *,
    llm_client: LLMClient | None = None,
) -> ExtractionResult:
    """Extract items and flag broken records from sanitized `UntrustedContent`."""
    if content.source_type in ("json", "jsonl"):
        result = _extract_from_json(content)
    elif content.source_type == "csv":
        result = _extract_from_csv(content)
    else:
        result = _extract_from_text(content)

    doc_anoms = _scan_general_document_anomalies(content)
    for da in doc_anoms:
        if da not in result.anomalies:
            result.anomalies.append(da)
    if result.has_broken_records:
        for it in result.items:
            it.trusted = False

    if not result.items and llm_client is not None and llm_client.enabled:
        proposal = llm_client.propose_extractions(content)
        if proposal:
            result = _merge_verified_llm_proposals(result, proposal, content)
    return result


def load_household_profile(profile_path: Path | str) -> HouseholdProfile:
    """Load `household/profile.json` including vehicles (make/model/year) and sandbox contact."""
    p = Path(profile_path)
    if not p.is_file():
        return HouseholdProfile(household_name="Demo Household", contact={}, vehicles=[], members=[])
    content = ingest_file(p)
    data = content.structured_data if isinstance(content.structured_data, dict) else json.loads(content.sanitized_text)

    contact_raw = data.get("contact") or {}
    contact = {str(k): str(v) for k, v in contact_raw.items() if isinstance(v, (str, int, float))}

    vehicles: list[VehicleRecord] = []
    for v in data.get("vehicles") or []:
        if not isinstance(v, dict):
            continue
        make = str(v.get("make") or "").strip()
        model = str(v.get("model") or "").strip()
        raw_year = v.get("year", 0)
        anoms: list[str] = []
        try:
            year = int(raw_year)
            if year < 1980 or year > 2030:
                anoms.append(f"BROKEN_RECORD:IMPOSSIBLE_VEHICLE_YEAR:{raw_year}")
        except (TypeError, ValueError):
            year = 0
            anoms.append(f"BROKEN_RECORD:INVALID_VEHICLE_YEAR:{raw_year}")
        if make and model:
            vehicles.append(
                VehicleRecord(
                    make=make,
                    model=model,
                    year=year,
                    vin=str(v.get("vin") or "").strip(),
                    anomalies=anoms,
                )
            )

    return HouseholdProfile(
        household_name=str(data.get("household_name") or "Household").strip(),
        contact=contact,
        vehicles=vehicles,
        members=list(data.get("members") or data.get("children") or []),
    )
