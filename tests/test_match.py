"""Unit tests for inventory deduplication, recall matching tiers, and LLM proposal gating."""

from __future__ import annotations

from pathlib import Path

from recall_sentry import REPO_ROOT
from recall_sentry.extract import ExtractedItem, VehicleRecord
from recall_sentry.inventory import InventoryDB
from recall_sentry.match import (
    ConfidenceTier,
    match_inventory,
    score_item_against_recall,
    verify_llm_match_proposal,
)
from recall_sentry.policy import PolicyGate
from recall_sentry.recalls import RecallClient


def _load_fixture_recalls(tmp_path: Path):
    gate = PolicyGate(workspace_root=tmp_path)
    client = RecallClient(
        gate=gate,
        fixtures_dir=REPO_ROOT / "fixtures",
        mode="mock",
        include_sandbox_demo=True,
    )
    cpsc = client.fetch_cpsc_recalls()
    nhtsa = client.fetch_nhtsa_vehicle_recalls(
        VehicleRecord(make="Honda", model="Odyssey", year=2022)
    )
    return cpsc, nhtsa


def test_identifier_confirmed_brand_likely_and_conflict_possible(tmp_path: Path) -> None:
    cpsc, nhtsa = _load_fixture_recalls(tmp_path)
    by_num = {r.recall_number: r for r in cpsc}

    # 1. Exact identifier match on CHE-US packaging code X004N3MGCB -> CONFIRMED
    robot_item = ExtractedItem(
        brand="CHE-US",
        product_name="CHE-US Magnetic Robot Toys",
        asin="X004N3MGCB",
        retailer="Amazon.com",
        order_id="114-1",
    )
    m_robot = score_item_against_recall(robot_item, by_num["27096"])
    assert m_robot.tier is ConfidenceTier.CONFIRMED
    assert m_robot.actionable is True

    # 2. Brand + product type without model code -> LIKELY
    bouncer_item = ExtractedItem(
        brand="Kidsview",
        product_name="Kidsview Khaki Infant Bouncer Seat",
        retailer="Amazon.com",
        order_id="114-2",
    )
    m_bouncer = score_item_against_recall(bouncer_item, by_num["27092"])
    assert m_bouncer.tier is ConfidenceTier.LIKELY
    assert m_bouncer.actionable is True

    # 3. Same brand, different explicit model -> POSSIBLE (human review queue only)
    other_stroller = ExtractedItem(
        brand="Northwind Strollers",
        product_name="Northwind Breeze Umbrella Stroller",
        model="NW-BREEZE-2024",
    )
    m_diff_model = score_item_against_recall(other_stroller, by_num["SANDBOX-001"])
    assert m_diff_model.tier is ConfidenceTier.POSSIBLE
    assert m_diff_model.actionable is False
    assert m_diff_model.review_queue is True

    # 4. Completely different brand helmet -> NONE against Cipton recall
    giro_helmet = ExtractedItem(
        brand="Giro",
        product_name="Giro Scamp II Youth Bike Helmet",
        model="GIRO-SCAMP2",
    )
    m_giro = score_item_against_recall(giro_helmet, by_num["27098"])
    assert m_giro.tier is ConfidenceTier.NONE

    # 5. Vehicle NHTSA recall match
    matches = match_inventory(
        [robot_item, giro_helmet],
        cpsc,
        vehicles=[VehicleRecord(make="Honda", model="Odyssey", year=2022)],
        nhtsa_recalls=nhtsa,
    )
    veh_hits = [m for m in matches if m.vehicle is not None]
    assert len(veh_hits) == 5


def test_broken_record_held_for_review_and_llm_proposal_gated(tmp_path: Path) -> None:
    cpsc, _ = _load_fixture_recalls(tmp_path)
    by_num = {r.recall_number: r for r in cpsc}

    untrusted_item = ExtractedItem(
        brand="Northwind Strollers",
        product_name="Northwind Glide Compact Travel Stroller",
        model="NW-GLIDE-2025",
        anomalies=["BROKEN_RECORD:IMPOSSIBLE_DATE:2026-02-30"],
        trusted=False,
    )
    m = score_item_against_recall(untrusted_item, by_num["SANDBOX-001"])
    assert m.tier is ConfidenceTier.CONFIRMED
    assert m.actionable is False
    assert m.review_queue is True

    # Ungrounded LLM proposal (unrelated brand & no shared ID) must be rejected by code
    lego_item = ExtractedItem(brand="LEGO", product_name="LEGO Classic Bricks", sku="LEGO-10696")
    rejected = verify_llm_match_proposal(
        lego_item, by_num["27096"], "CONFIRMED", "Model hallucinated a match"
    )
    assert rejected is None

    # LLM cannot promote brand+type match to CONFIRMED without shared identifier
    bouncer_item = ExtractedItem(brand="Kidsview", product_name="Kidsview Infant Bouncer")
    capped = verify_llm_match_proposal(
        bouncer_item, by_num["27092"], "CONFIRMED", "Same brand and product"
    )
    assert capped is not None
    assert capped.tier is ConfidenceTier.LIKELY


def test_inventory_sqlite_deduplicates_by_retailer_order_sku(tmp_path: Path) -> None:
    db = InventoryDB(tmp_path / "inventory.db")
    item = ExtractedItem(
        brand="Northwind Strollers",
        product_name="Northwind Glide Stroller",
        model="NW-GLIDE-2025",
        sku="ACME-NW-2025",
        retailer="Acme Kids Co.",
        order_id="ACME-2026-90411",
    )
    id1, created1 = db.upsert_item(item)
    id2, created2 = db.upsert_item(item)
    assert created1 is True
    assert created2 is False
    assert id1 == id2
    assert len(db.list_items()) == 1
