"""CLI entrypoint:
`python -m recall_sentry demo | run --once | watch | sweep | dashboard | kill | verify <run> | replay <run> | approvals`.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

from recall_sentry import Settings
from recall_sentry.dashboard import DashboardServer, run_terminal_tail
from recall_sentry.runner import (
    RunOutcome,
    list_approvals,
    run_once_sync,
    trigger_kill_switch,
    watch_inbox,
)
from recall_sentry.trace import format_replay, verify_trace


def _resolve_run_target(settings: Settings, target: str) -> Path:
    direct = Path(target)
    if direct.exists():
        return direct
    in_runs = settings.runs_dir / target
    if in_runs.exists():
        return in_runs
    return direct


def _print_outcome(outcome: RunOutcome) -> None:
    print(f"Receipt Sentry [{outcome.mode.upper()}] run={outcome.run_id} status={outcome.status}")
    print(
        f"  Receipts scanned: {outcome.files_scanned} | Inventory items: {outcome.inventory_count} "
        f"(deduped: {outcome.deduplicated_count})"
    )
    if outcome.broken_records:
        print(f"  Flagged anomalies: {len(outcome.broken_records)} ({', '.join(outcome.broken_records)})")

    if outcome.product_matches:
        print("  Product recall matches:")
        for m in outcome.product_matches:
            iname = m.item.product_name if m.item else "?"
            tag = "ACTIONABLE" if m.actionable else "REVIEW_QUEUE"
            print(f"    - [{m.tier.value}] {iname} -> {m.recall.recall_id} ({tag}: {m.reason})")

    if outcome.vehicle_matches:
        print(f"  Vehicle recall campaigns matched: {len(outcome.vehicle_matches)}")
        for vm in outcome.vehicle_matches[:3]:
            print(f"    - [{vm.recall.recall_number}] {vm.recall.title}")

    if outcome.claims:
        print("  Policy-gated claim decisions:")
        for c in outcome.claims:
            conf = f" confirmation={c.confirmation_number}" if c.confirmation_number else ""
            extra = f" -> {c.approval_file}" if c.approval_file else ""
            print(f"    - {c.recall_id}: {c.status}{conf} ({c.portal_url}){extra}")

    print(f"  Artifacts written to: {outcome.run_dir}")
    print(f"    - notice:   {outcome.notice_path}")
    print(f"    - reminder: {outcome.reminder_path}")
    print(f"    - trace:    {outcome.trace_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="recall_sentry",
        description="Receipt Sentry — household receipt & product safety recall agent",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run offline deterministic demo against household/")
    p_demo.add_argument("--household-dir", type=Path, default=None)
    p_demo.add_argument("--runs-dir", type=Path, default=None)
    p_demo.add_argument(
        "--slow",
        action="store_true",
        help="Sleep DEMO_STEP_DELAY seconds (default 1.5) between steps for live dashboard/video",
    )
    p_demo.add_argument("--step-delay", type=float, default=None)

    p_run = sub.add_parser("run", help="Run the recall check pipeline")
    p_run.add_argument("--once", action="store_true", help="Execute a single pipeline pass and exit")
    p_run.add_argument("--mode", choices=["mock", "live"], default=None)
    p_run.add_argument("--household-dir", type=Path, default=None)
    p_run.add_argument("--runs-dir", type=Path, default=None)
    p_run.add_argument("--slow", action="store_true", help="Sleep DEMO_STEP_DELAY between steps")
    p_run.add_argument("--step-delay", type=float, default=None)

    p_watch = sub.add_parser("watch", help="Poll household/inbox for new receipts and run automatically")
    p_watch.add_argument("--interval", type=float, default=None, help="Override WATCH_INTERVAL seconds (default 10)")
    p_watch.add_argument("--max-runs", type=int, default=None)
    p_watch.add_argument("--mode", choices=["mock", "live"], default=None)
    p_watch.add_argument("--household-dir", type=Path, default=None)
    p_watch.add_argument("--runs-dir", type=Path, default=None)
    p_watch.add_argument("--slow", action="store_true", help="Sleep DEMO_STEP_DELAY between steps (for live dashboard/video)")

    p_sweep = sub.add_parser("sweep", help="Re-check entire inventory against recalls")
    p_sweep.add_argument("--mode", choices=["mock", "live"], default=None)
    p_sweep.add_argument("--household-dir", type=Path, default=None)
    p_sweep.add_argument("--runs-dir", type=Path, default=None)

    p_dash = sub.add_parser("dashboard", help="Serve live SSE monitoring dashboard on 127.0.0.1:8765")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=None)
    p_dash.add_argument("--tail", action="store_true", help="Terminal tail mode instead of HTTP UI")

    sub.add_parser("kill", help="Activate emergency kill switch (writes STOP file)")

    p_approvals = sub.add_parser("approvals", help="List parked external claim approvals")
    p_approvals.add_argument("--approvals-dir", type=Path, default=None)

    p_verify = sub.add_parser("verify", help="Verify SHA-256 hash chain of a run trace")
    p_verify.add_argument("run_target", help="Run ID or path to run folder / trace.jsonl")

    p_replay = sub.add_parser("replay", help="Print human-readable timeline of a run trace")
    p_replay.add_argument("run_target", help="Run ID or path to run folder / trace.jsonl")

    args = parser.parse_args(argv)
    settings = Settings.from_env()

    if args.command == "kill":
        stop_file = trigger_kill_switch(settings.workspace_root, reason="cli_kill")
        print(f"KILL SWITCH ARMED: wrote {stop_file}")
        return 0

    if args.command == "approvals":
        ap_dir = args.approvals_dir.resolve() if args.approvals_dir else settings.approvals_dir
        items = list_approvals(ap_dir)
        if not items:
            print(f"No parked approvals in {ap_dir}")
            return 0
        print(f"Parked approvals ({len(items)}) in {ap_dir}:")
        for rec in items:
            shot = f" screenshot={rec.get('screenshot')}" if rec.get("screenshot") else ""
            print(
                f"  - [{rec.get('status', 'PENDING')}] {rec.get('recall_id')} | "
                f"url={rec.get('portal_url')}{shot} | file={rec.get('_file')}"
            )
        return 0

    if args.command == "dashboard":
        if args.tail:
            return run_terminal_tail(settings)
        with DashboardServer(settings, host=args.host, port=args.port) as srv:
            print(f"Receipt Sentry Live Dashboard listening on {srv.base_url} (Ctrl+C to stop)")
            try:
                while True:
                    time.sleep(0.5)
            except KeyboardInterrupt:
                print("\nStopping dashboard...")
        return 0

    if args.command == "watch":
        if args.mode:
            settings.mode = args.mode
        if args.household_dir is not None:
            settings.household_dir = args.household_dir.resolve()
        if args.runs_dir is not None:
            settings.runs_dir = args.runs_dir.resolve()
        if args.slow:
            settings.step_delay_seconds = settings.demo_step_delay
        interval = args.interval if args.interval is not None else settings.poll_interval_seconds
        print(
            f"Watching {settings.household_dir / 'inbox'} every {interval:.1f}s "
            f"(touch {settings.stop_file} or Ctrl+C to stop)..."
        )
        try:
            asyncio.run(
                watch_inbox(
                    settings,
                    interval_seconds=interval,
                    max_runs=args.max_runs,
                    on_run=_print_outcome,
                )
            )
        except KeyboardInterrupt:
            return 0
        return 0

    if args.command == "sweep":
        if args.mode:
            settings.mode = args.mode
        if args.household_dir is not None:
            settings.household_dir = args.household_dir.resolve()
        if args.runs_dir is not None:
            settings.runs_dir = args.runs_dir.resolve()
        outcome = run_once_sync(settings, run_prefix="sweep")
        _print_outcome(outcome)
        return 0 if outcome.status == "COMPLETED" else 1

    if args.command == "demo":
        settings.mode = "mock"
        if args.household_dir is not None:
            settings.household_dir = args.household_dir.resolve()
        if args.runs_dir is not None:
            settings.runs_dir = args.runs_dir.resolve()
        if args.step_delay is not None:
            settings.step_delay_seconds = args.step_delay
        elif args.slow:
            settings.step_delay_seconds = settings.demo_step_delay
        outcome = run_once_sync(
            settings,
            run_prefix="demo",
            include_sandbox_demo=True,
            reingest_all=True,
            reset_inventory=True,
        )
        ver = verify_trace(outcome.run_dir)
        _print_outcome(outcome)
        print(
            f"  Audit trace verified: {'OK' if ver.ok else 'FAILED'} "
            f"({ver.event_count} events, sha256={ver.final_hash[:16]}...)"
        )
        return 0 if (ver.ok and outcome.status == "COMPLETED") else 1

    if args.command == "run":
        if args.mode:
            settings.mode = args.mode
        if args.household_dir is not None:
            settings.household_dir = args.household_dir.resolve()
        if args.runs_dir is not None:
            settings.runs_dir = args.runs_dir.resolve()
        if args.step_delay is not None:
            settings.step_delay_seconds = args.step_delay
        elif args.slow:
            settings.step_delay_seconds = settings.demo_step_delay
        outcome = run_once_sync(settings, run_prefix="run")
        _print_outcome(outcome)
        return 0 if outcome.status == "COMPLETED" else 1

    if args.command == "verify":
        target = _resolve_run_target(settings, args.run_target)
        res = verify_trace(target)
        if res.ok:
            print(
                f"VERIFY OK: {target} ({res.event_count} hash-chained events, "
                f"final_hash={res.final_hash})"
            )
            return 0
        print(f"VERIFY FAILED: {target} — {res.error}", file=sys.stderr)
        return 1

    if args.command == "replay":
        target = _resolve_run_target(settings, args.run_target)
        try:
            print(format_replay(target))
        except (FileNotFoundError, ValueError) as exc:
            print(f"REPLAY ERROR: {exc}", file=sys.stderr)
            return 1
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
