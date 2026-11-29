"""Candidate generation and confidence-tiered recall matching.

Scoring hierarchy:
  1. Exact identifier match (model / SKU / UPC / ASIN / packaging code) -> CONFIRMED
  2. Brand agreement + product-type/noun agreement (no conflicting model) -> LIKELY
  3. Partial / fuzzy overlap -> POSSIBLE (routed to human review queue only)

Principle ("model proposes, code decides"):
  LLM match proposals are accepted ONLY when deterministic code confirms either a
  shared identifier OR brand + product-type agreement. Untrusted/broken records
  are downgraded to human review (`actionable=False`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from recall_sentry.extract import ExtractedItem, VehicleRecord
from recall_sentry.llm import LLMClient
from recall_sentry.recalls import RecallNotice


class ConfidenceTier(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    POSSIBLE = "POSSIBLE"
    NONE = "NONE"


STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "set",
        "pack",
        "of",
        "in",
        "to",
        "from",
        "by",
        "due",
        "risk",
        "serious",
        "injury",
        "death",
        "hazard",
        "recalls",
        "recalled",
        "recall",
        "violate",
        "mandatory",
        "standard",
        "sold",
        "online",
        "new",
        "kids",
        "child",
        "children",
        "baby",
        "infant",
        "co",
        "inc",
        "llc",
        "ltd",
        "corp",
        "group",
        "usa",
        "brand",
        "color",
        "size",
        "small",
        "medium",
        "large",
        "black",
        "white",
        "blue",
        "green",
        "gray",
        "pink",
        "red",
    }
)


def _norm_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]", "", raw.strip().lower())
    return cleaned if len(cleaned) >= 4 else ""


BRAND_GENERIC_NOUNS = frozenset(
    {
        "stroller",
        "strollers",
        "toy",
        "toys",
        "helmet",
        "helmets",
        "bag",
        "bags",
        "tool",
        "tools",
        "bouncer",
        "bouncers",
        "adapter",
        "adapters",
        "gear",
        "products",
    }
)


def _norm_brand_tokens(raw: str) -> set[str]:
    tokens = {
        t
        for t in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)?", raw.lower())
        if len(t) >= 2 and t not in STOPWORDS and t not in BRAND_GENERIC_NOUNS
    }
    # Also include hyphen-joined and split variants (e.g., "che-us" -> "che-us", "che")
    expanded = set(tokens)
    for tok in list(tokens):
        if "-" in tok:
            expanded.add(tok.replace("-", ""))
    return expanded


def _product_tokens(raw: str) -> set[str]:
    words = re.findall(r"[a-z0-9]{3,}", raw.lower())
    out: set[str] = set()
    for w in words:
        if w in STOPWORDS:
            continue
        out.add(w)
        # Simple plural stemming (strollers -> stroller, toys -> toy, helmets -> helmet)
        if len(w) > 4 and w.endswith("s") and not w.endswith("ss"):
            out.add(w[:-1])
    return out


@dataclass(slots=True)
class RecallMatch:
    tier: ConfidenceTier
    score: float
    reason: str
    recall: RecallNotice
    item: ExtractedItem | None = None
    vehicle: VehicleRecord | None = None
    shared_identifiers: list[str] = field(default_factory=list)
    matched_brand: str = ""
    matched_type_tokens: list[str] = field(default_factory=list)
    actionable: bool = False
    review_queue: bool = False
    llm_proposed: bool = False


def _item_identifiers(item: ExtractedItem) -> dict[str, str]:
    """Map normalized identifier -> human-readable identifier string."""
    out: dict[str, str] = {}
    for raw in (item.model, item.sku, item.upc, item.asin):
        n = _norm_id(raw)
        if n:
            out[n] = raw.strip()
    return out


def _recall_identifiers(recall: RecallNotice) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in (*recall.models, *recall.upcs):
        n = _norm_id(raw)
        if n:
            out[n] = raw.strip()
    return out


def _brand_matches_recall(item: ExtractedItem, recall: RecallNotice) -> str:
    if not item.brand.strip():
        return ""
    item_brands = _norm_brand_tokens(item.brand)
    if not item_brands:
        return ""

    recall_brand_corpus = " ".join(
        [
            recall.title,
            *recall.product_names,
            *recall.manufacturers,
            *recall.retailers,
        ]
    )
    recall_tokens = _norm_brand_tokens(recall_brand_corpus)

    # Prefer full hyphenated or exact primary brand token match
    primary = item.brand.strip().lower()
    primary_compact = re.sub(r"[^a-z0-9]", "", primary)
    if primary in recall_brand_corpus.lower():
        return item.brand.strip()
    for btok in sorted(item_brands, key=len, reverse=True):
        if len(btok) >= 3 and btok in recall_tokens:
            return btok
    if len(primary_compact) >= 4 and primary_compact in recall_tokens:
        return item.brand.strip()
    return ""


def _product_type_overlap(item: ExtractedItem, recall: RecallNotice) -> list[str]:
    brand_toks = _norm_brand_tokens(item.brand)
    item_toks = _product_tokens(item.product_name) - brand_toks
    recall_corpus = " ".join(
        [*recall.product_names, *recall.product_types, recall.title]
    )
    recall_toks = _product_tokens(recall_corpus) - brand_toks
    return sorted(item_toks & recall_toks)



_AUDIENCE_WORDS = {"kids", "kid", "youth", "children", "childrens", "child", "baby", "babies",
                   "toddler", "toddlers", "infant", "infants", "adult", "adults", "brand", "brands"}
STALE_RECALL_DAYS = 365


def _parse_day(raw: str):
    from datetime import date
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", raw or "")
    if not m:
        return None
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def _product_line_conflict(item: ExtractedItem, recall: RecallNotice) -> str:
    """Return the recalled product line name when it clearly differs from the item's.

    For each recalled product name that contains the item's brand, the first
    distinctive word after the brand is its product line ("Giro Merit").
    If every such line word is missing from the item's name, the item is a
    different product from the same brand.
    """
    brand_toks = _norm_brand_tokens(item.brand)
    if not brand_toks:
        return ""
    item_toks = _product_tokens(item.product_name) | _product_tokens(item.model)
    lines: list[str] = []
    for name in (*recall.product_names, recall.title):
        words = re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)?", name.lower())
        idx = next((i for i, w in enumerate(words) if w in brand_toks or w.replace("-", "") in brand_toks), -1)
        if idx < 0:
            continue
        nxt = next(
            (w for w in words[idx + 1:] if len(w) >= 3 and w not in STOPWORDS and w not in _AUDIENCE_WORDS),
            "",
        )
        if not nxt:
            continue
        if nxt in item_toks or nxt.rstrip("s") in item_toks:
            return ""  # at least one recalled line matches the item
        lines.append(nxt)
    return lines[0] if lines else ""


def score_item_against_recall(item: ExtractedItem, recall: RecallNotice) -> RecallMatch:
    """Deterministic scoring of an inventory item against a CPSC recall notice."""
    item_ids = _item_identifiers(item)
    rec_ids = _recall_identifiers(recall)

    shared_norms = sorted(set(item_ids) & set(rec_ids))
    shared_display = [item_ids[k] for k in shared_norms]
    brand_hit = _brand_matches_recall(item, recall)
    type_overlap = _product_type_overlap(item, recall)

    # Check if both sides specify explicit model codes and they conflict
    item_model_norm = _norm_id(item.model)
    recall_model_norms = {_norm_id(m) for m in recall.models if _norm_id(m)}
    has_model_conflict = bool(
        item_model_norm
        and recall_model_norms
        and item_model_norm not in recall_model_norms
        and not shared_norms
    )

    if shared_display:
        tier = ConfidenceTier.CONFIRMED
        score = 0.98 if brand_hit else 0.95
        reason = f"Exact product identifier match: {', '.join(shared_display)}"
    elif brand_hit and type_overlap and not has_model_conflict and not _product_line_conflict(item, recall):
        tier = ConfidenceTier.LIKELY
        score = min(0.89, 0.76 + 0.04 * len(type_overlap))
        reason = (
            f"Brand '{brand_hit}' + product type agreement ({', '.join(type_overlap[:4])})"
        )
    elif brand_hit and type_overlap and _product_line_conflict(item, recall):
        line = _product_line_conflict(item, recall)
        tier = ConfidenceTier.POSSIBLE
        score = 0.56
        reason = (
            f"Brand '{brand_hit}' + product type agree, but the recalled product line '{line}' "
            f"is not in the item name '{item.product_name}'"
        )
    elif brand_hit and has_model_conflict:
        tier = ConfidenceTier.POSSIBLE
        score = 0.55
        reason = (
            f"Brand '{brand_hit}' matches, but item model '{item.model}' differs from recalled model(s) "
            f"{list(recall.models)}"
        )
    elif brand_hit:
        tier = ConfidenceTier.POSSIBLE
        score = 0.50
        reason = f"Brand '{brand_hit}' appears in recall, but product type overlap is weak"
    elif len(type_overlap) >= 2 and not item.brand.strip():
        tier = ConfidenceTier.POSSIBLE
        score = 0.48
        reason = f"Unbranded item shares product keywords ({', '.join(type_overlap[:4])})"
    else:
        return RecallMatch(
            tier=ConfidenceTier.NONE,
            score=0.0,
            reason="No identifier or brand+product match",
            recall=recall,
            item=item,
        )

    # A recall announced long before the purchase rarely covers a new unit: downgrade to review.
    bought, announced = _parse_day(item.purchase_date), _parse_day(recall.recall_date)
    if (
        tier is ConfidenceTier.LIKELY
        and bought and announced
        and (bought - announced).days > STALE_RECALL_DAYS
    ):
        tier = ConfidenceTier.POSSIBLE
        score = min(score, 0.58)
        reason = (
            f"{reason}; but the recall ({announced.isoformat()}) predates the purchase "
            f"({bought.isoformat()}) by over a year"
        )

    # Safety rule: broken / untrusted receipt records NEVER auto-execute actions; route to review!
    if not item.trusted:
        return RecallMatch(
            tier=tier,
            score=score,
            reason=f"{reason} [HELD: source receipt has broken-record anomalies {item.anomalies}]",
            recall=recall,
            item=item,
            shared_identifiers=shared_display,
            matched_brand=brand_hit,
            matched_type_tokens=type_overlap,
            actionable=False,
            review_queue=True,
        )

    actionable = tier in (ConfidenceTier.CONFIRMED, ConfidenceTier.LIKELY)
    review_queue = tier is ConfidenceTier.POSSIBLE
    return RecallMatch(
        tier=tier,
        score=score,
        reason=reason,
        recall=recall,
        item=item,
        shared_identifiers=shared_display,
        matched_brand=brand_hit,
        matched_type_tokens=type_overlap,
        actionable=actionable,
        review_queue=review_queue,
    )


def verify_llm_match_proposal(
    item: ExtractedItem,
    recall: RecallNotice,
    proposed_tier_str: str,
    rationale: str,
) -> RecallMatch | None:
    """'Model proposes, code decides': accept an LLM match proposal ONLY if deterministic
    code confirms a shared identifier OR brand + product-type agreement.
    """
    det = score_item_against_recall(item, recall)
    has_shared_id = bool(det.shared_identifiers)
    has_brand_and_type = bool(det.matched_brand and det.matched_type_tokens)

    if not (has_shared_id or has_brand_and_type):
        # Reject ungrounded LLM match suggestion
        return None

    # Never allow LLM to promote to CONFIRMED without an actual shared identifier
    if proposed_tier_str == "CONFIRMED" and not has_shared_id:
        effective_tier = ConfidenceTier.LIKELY
    else:
        try:
            effective_tier = ConfidenceTier(proposed_tier_str)
        except ValueError:
            effective_tier = det.tier

    if effective_tier is ConfidenceTier.NONE:
        return None

    actionable = effective_tier in (ConfidenceTier.CONFIRMED, ConfidenceTier.LIKELY) and item.trusted
    review_queue = (effective_tier is ConfidenceTier.POSSIBLE) or (not item.trusted)
    return RecallMatch(
        tier=effective_tier,
        score=det.score,
        reason=f"{det.reason} (LLM rationale verified: {rationale[:120]})",
        recall=recall,
        item=item,
        shared_identifiers=det.shared_identifiers,
        matched_brand=det.matched_brand,
        matched_type_tokens=det.matched_type_tokens,
        actionable=actionable,
        review_queue=review_queue,
        llm_proposed=True,
    )


def generate_candidates(item: ExtractedItem, recalls: list[RecallNotice]) -> list[RecallNotice]:
    """Fast keyword/brand/identifier candidate filter before detailed scoring."""
    item_ids = set(_item_identifiers(item))
    brand_toks = _norm_brand_tokens(item.brand)
    prod_toks = _product_tokens(item.product_name)
    candidates: list[RecallNotice] = []

    for rec in recalls:
        if rec.source != "CPSC":
            continue
        rec_ids = set(_recall_identifiers(rec))
        if item_ids & rec_ids:
            candidates.append(rec)
            continue
        corpus = " ".join([rec.title, *rec.product_names, *rec.manufacturers, *rec.product_types])
        rec_brand_toks = _norm_brand_tokens(corpus)
        rec_prod_toks = _product_tokens(corpus)
        if (brand_toks & rec_brand_toks) or len(prod_toks & rec_prod_toks) >= 1:
            candidates.append(rec)
    return candidates


def match_inventory(
    items: list[ExtractedItem],
    cpsc_recalls: list[RecallNotice],
    *,
    vehicles: list[VehicleRecord] | None = None,
    nhtsa_recalls: list[RecallNotice] | None = None,
    llm_client: LLMClient | None = None,
) -> list[RecallMatch]:
    """Match all household items and vehicles against CPSC and NHTSA recalls."""
    matches: list[RecallMatch] = []
    seen_pairs: set[tuple[str, str]] = set()

    for item in items:
        item_key = f"{item.retailer}|{item.order_id}|{item.sku}|{item.product_name}"
        candidates = generate_candidates(item, cpsc_recalls)
        by_recall_id: dict[str, RecallMatch] = {}

        for rec in candidates:
            m = score_item_against_recall(item, rec)
            if m.tier is not ConfidenceTier.NONE:
                by_recall_id[rec.recall_id] = m

        if llm_client is not None and llm_client.enabled and candidates:
            proposals = llm_client.propose_matches(
                item_summary={
                    "brand": item.brand,
                    "product_name": item.product_name,
                    "model": item.model,
                    "sku": item.sku,
                    "upc": item.upc,
                    "asin": item.asin,
                },
                candidate_summaries=[
                    {
                        "recall_id": c.recall_id,
                        "title": c.title,
                        "product_names": list(c.product_names),
                        "models": list(c.models),
                    }
                    for c in candidates
                ],
            )
            cand_map = {c.recall_id: c for c in candidates}
            for prop in proposals:
                rid = str(prop.get("recall_id") or "")
                cand = cand_map.get(rid)
                if cand is None:
                    continue
                verified = verify_llm_match_proposal(
                    item,
                    cand,
                    str(prop.get("confidence") or "NONE"),
                    str(prop.get("rationale") or ""),
                )
                if verified is not None and rid not in by_recall_id:
                    by_recall_id[rid] = verified

        for rid, match_obj in by_recall_id.items():
            pair = (item_key, rid)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                matches.append(match_obj)

    # Vehicle matching (exact make + model + modelYear)
    for veh in vehicles or []:
        if veh.anomalies:
            continue
        for vrec in nhtsa_recalls or []:
            if (
                vrec.vehicle_make.lower() == veh.make.strip().lower()
                and vrec.vehicle_model.lower() == veh.model.strip().lower()
                and vrec.vehicle_year == veh.year
            ):
                matches.append(
                    RecallMatch(
                        tier=ConfidenceTier.CONFIRMED,
                        score=1.0,
                        reason=f"Exact vehicle match: {veh.year} {veh.make} {veh.model} ({vrec.recall_number})",
                        recall=vrec,
                        vehicle=veh,
                        shared_identifiers=[vrec.recall_number],
                        matched_brand=veh.make,
                        matched_type_tokens=["vehicle"],
                        actionable=True,
                        review_queue=False,
                    )
                )

    tier_rank = {
        ConfidenceTier.CONFIRMED: 0,
        ConfidenceTier.LIKELY: 1,
        ConfidenceTier.POSSIBLE: 2,
        ConfidenceTier.NONE: 3,
    }
    matches.sort(key=lambda m: (tier_rank[m.tier], -m.score, m.recall.recall_id))
    return matches
