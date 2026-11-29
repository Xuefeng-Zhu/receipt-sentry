from recall_sentry.extract import ExtractedItem
from recall_sentry.match import ConfidenceTier, score_item_against_recall
from recall_sentry.recalls import RecallNotice


def _recall(**kw) -> RecallNotice:
    base = dict(source="CPSC", recall_id="CPSC-1", recall_number="1", recall_date="2026-06-01",
                title="", description="", url="https://www.cpsc.gov/x")
    base.update(kw)
    return RecallNotice(**base)


def test_same_brand_different_product_line_is_only_possible() -> None:
    item = ExtractedItem(brand="Giro", product_name="Giro Scamp II Youth MIPS Bike Helmet",
                         purchase_date="2026-10-19")
    recall = _recall(title="Bell Sports Recalls Giro Merit Helmets", product_names=("Giro Merit helmets",),
                     product_types=("Bike Helmets",))
    m = score_item_against_recall(item, recall)
    assert m.tier is ConfidenceTier.POSSIBLE and not m.actionable


def test_matching_product_line_stays_likely() -> None:
    item = ExtractedItem(brand="Giro", product_name="Giro Merit Bike Helmet", purchase_date="2026-10-19")
    recall = _recall(title="Giro Merit Helmets Recalled", product_names=("Giro Merit helmets",),
                     product_types=("Bike Helmets",))
    assert score_item_against_recall(item, recall).tier is ConfidenceTier.LIKELY


def test_recall_years_before_purchase_is_downgraded() -> None:
    item = ExtractedItem(brand="Acme", product_name="Acme Glide Stroller", purchase_date="2026-10-01")
    recall = _recall(recall_date="2019-08-01", title="Acme Recalls Glide Strollers",
                     product_names=("Acme Glide strollers",), product_types=("Strollers",))
    m = score_item_against_recall(item, recall)
    assert m.tier is ConfidenceTier.POSSIBLE and "predates the purchase" in m.reason
