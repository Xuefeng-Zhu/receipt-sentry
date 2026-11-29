from datetime import date

from recall_sentry.coverage import compute_coverage, read_visible_price
from recall_sentry.extract import ExtractedItem

TERMS = {
    "retailers": {"shop": {"return_days": 30, "price_protection_days": 14}},
    "brands": {"maker": {"warranty_months": 12}},
    "remind_within_days": 30,
}


def test_return_price_protection_and_warranty_dates() -> None:
    item = ExtractedItem(brand="Maker", product_name="Maker Lamp", retailer="Shop", purchase_date="2026-11-20")
    rep = compute_coverage([item], TERMS, date(2026, 11, 29))
    by = {e.kind: e for e in rep.entries}
    assert by["RETURN"].deadline == "2026-12-20" and by["RETURN"].days_left == 21 and by["RETURN"].urgent
    assert by["PRICE_PROTECTION"].deadline == "2026-12-04"
    assert by["WARRANTY"].deadline == "2027-11-20" and not by["WARRANTY"].urgent


def test_trial_renewal_detected_and_not_given_return_or_warranty() -> None:
    item = ExtractedItem(brand="Maker", product_name="Maker+ Membership (free trial; renews 2026-12-20, then 9.99 per month)",
                         retailer="Shop", purchase_date="2026-11-20")
    rep = compute_coverage([item], TERMS, date(2026, 11, 29))
    assert rep.entries == []
    assert rep.trials[0].deadline == "2026-12-20" and "$9.99/month" in rep.trials[0].detail


def test_expired_windows_are_not_urgent() -> None:
    item = ExtractedItem(brand="Maker", product_name="Maker Lamp", retailer="Shop", purchase_date="2025-01-01")
    rep = compute_coverage([item], TERMS, date(2026, 11, 29))
    assert all(not e.urgent for e in rep.entries)
    assert rep.upcoming() == []


def test_read_visible_price_prefers_price_label() -> None:
    assert read_visible_price("Ships free over $50. Price: $74.99 was $89.99") == 74.99
