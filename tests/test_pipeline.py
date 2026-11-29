"""End-to-end tests for the asyncio pipeline runner, cancellation, and CLI commands."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

import pytest

from recall_sentry import REPO_ROOT, Settings
from recall_sentry.__main__ import main as cli_main
from recall_sentry.runner import execute_pipeline
from recall_sentry.trace import load_trace_events, verify_trace


def _isolated_settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    shutil.copytree(REPO_ROOT / "household", ws / "household")
    shutil.copytree(REPO_ROOT / "fixtures", ws / "fixtures")
    # Clean any existing db/cache inside copied household
    for leftover in ("inventory.db", ".recall_cache.json"):
        p = ws / "household" / leftover
        if p.exists():
            p.unlink()
    return Settings(
        mode="mock",
        workspace_root=ws,
        household_dir=ws / "household",
        fixtures_dir=ws / "fixtures",
        runs_dir=ws / "runs",
        approvals_dir=ws / "approvals",
    )


def test_end_to_end_demo_pipeline_and_cli_verify_replay(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = _isolated_settings(tmp_path)
    outcome = asyncio.run(
        execute_pipeline(settings, run_prefix="demo", include_sandbox_demo=True, reingest_all=True)
    )

    assert outcome.status == "COMPLETED"
    assert outcome.files_scanned == 7
    assert outcome.inventory_count == 11
    assert outcome.broken_records == []

    actionable_ids = {m.recall.recall_id for m in outcome.product_matches if m.actionable}
    assert "CPSC-27096" in actionable_ids
    assert "CPSC-SANDBOX-001" in actionable_ids
    assert len(outcome.vehicle_matches) == 5

    by_recall_claim = {c.recall_id: c for c in outcome.claims}
    sb_claim = by_recall_claim["CPSC-SANDBOX-001"]
    assert sb_claim.status == "SUBMITTED_SANDBOX"
    assert sb_claim.confirmation_number.startswith("NW-CLM-2026-")
    assert (settings.workspace_root / sb_claim.screenshot_path).is_file()
    assert by_recall_claim["CPSC-27096"].status == "PARKED_FOR_APPROVAL"
    assert (settings.workspace_root / by_recall_claim["CPSC-27096"].approval_file).is_file()

    # Price protection: the sandbox store's price dropped, so a price adjustment was filed on the sandbox
    pa = by_recall_claim["PRICEADJ-BS-SM200"]
    assert pa.status == "SUBMITTED_SANDBOX"
    assert pa.confirmation_number.startswith("CLM-BS-PA-2026-")
    kinds = {e.kind for e in outcome.coverage.entries + outcome.coverage.trials}
    assert {"RETURN", "WARRANTY", "PRICE_PROTECTION", "TRIAL"} <= kinds

    assert outcome.notice_path is not None and outcome.notice_path.is_file()
    notice_txt = outcome.notice_path.read_text(encoding="utf-8")
    assert "STOP USING IMMEDIATELY" in notice_txt
    assert sb_claim.confirmation_number in notice_txt
    assert "CHE-US Magnetic Robot Toys" in notice_txt
    assert "Northwind Glide Compact Travel Stroller" in notice_txt

    assert outcome.reminder_path is not None and outcome.reminder_path.is_file()
    ics_txt = outcome.reminder_path.read_text(encoding="utf-8")
    assert "BEGIN:VCALENDAR" in ics_txt
    assert "BEGIN:VEVENT" in ics_txt

    ver = verify_trace(outcome.run_dir)
    assert ver.ok is True

    # Test CLI verify and replay commands
    rc_verify = cli_main(["verify", str(outcome.run_dir)])
    assert rc_verify == 0
    rc_replay = cli_main(["replay", str(outcome.run_dir)])
    assert rc_replay == 0
    out = capsys.readouterr().out
    assert "VERIFY OK" in out
    assert "Receipt Sentry Replay" in out


def test_pipeline_cancellation_marks_run_killed_in_valid_trace(tmp_path: Path) -> None:
    settings = _isolated_settings(tmp_path)

    async def _start_and_cancel() -> None:
        task = asyncio.create_task(execute_pipeline(settings, run_prefix="canceltest"))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(_start_and_cancel())

    run_dirs = list(settings.runs_dir.iterdir())
    assert len(run_dirs) == 1
    events = load_trace_events(run_dirs[0])
    assert events[-1]["event_type"] == "run_killed"
    assert verify_trace(run_dirs[0]).ok is True


def test_repeated_demo_resets_inventory_and_run_matches_whole_inventory(
    tmp_path: Path,
) -> None:
    settings = _isolated_settings(tmp_path)
    settings.sandbox_port = 0

    # 1. Repeated demo runs both start fresh (deduped == 0) and find both product recalls
    demo1 = asyncio.run(
        execute_pipeline(
            settings,
            run_prefix="demo",
            include_sandbox_demo=True,
            reingest_all=True,
            reset_inventory=True,
        )
    )
    demo2 = asyncio.run(
        execute_pipeline(
            settings,
            run_prefix="demo",
            include_sandbox_demo=True,
            reingest_all=True,
            reset_inventory=True,
        )
    )
    for d in (demo1, demo2):
        assert d.inventory_count == 11
        assert d.deduplicated_count == 0
        assert {m.recall.recall_id for m in d.product_matches if m.actionable} == {
            "CPSC-27096",
            "CPSC-SANDBOX-001",
        }

    # 2. Subsequent incremental `run` with a new non-recalled receipt STILL matches existing inventory
    extra_receipt = settings.household_dir / "inbox" / "08_extra_cup.txt"
    extra_receipt.write_text(
        "Retailer: Target\nOrder ID: TGT-EXTRA-7\nPurchase Date: 2026-11-10\n"
        "- Munchkin Miracle 360 Cup\n  Brand: Munchkin\n  SKU: MNK-360\n  Qty: 1\n  Price: $7.99\n"
        "Subtotal: $7.99\nTax: $0.00\nOrder Total: $7.99\n",
        encoding="utf-8",
    )
    inc_run = asyncio.run(execute_pipeline(settings, run_prefix="run"))
    assert inc_run.items_extracted == 1
    assert inc_run.inventory_count == 12
    assert {m.recall.recall_id for m in inc_run.product_matches if m.actionable} == {
        "CPSC-27096",
        "CPSC-SANDBOX-001",
    }
