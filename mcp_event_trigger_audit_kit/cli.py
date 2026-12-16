"""CLI: python -m mcp_event_trigger_audit_kit audit|demo|check|evals"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .auditor import audit
from .loader import events_from_dicts, load_events, load_subscriptions, subscriptions_from_dicts
from .report import render_json, render_text
from . import scenarios


def _seeded_result():
    return audit(
        subscriptions_from_dicts(scenarios.SEEDED_SUBSCRIPTIONS),
        events_from_dicts(scenarios.SEEDED_EVENTS),
    )


def _clean_result():
    return audit(
        subscriptions_from_dicts(scenarios.CLEAN_SUBSCRIPTIONS),
        events_from_dicts(scenarios.CLEAN_EVENTS),
    )


def run_evals() -> dict:
    seeded = _seeded_result()
    clean = _clean_result()
    by_class = seeded.findings_by_class()
    per_class = {}
    for name in sorted(scenarios.EXPECTED_BY_CLASS):
        planted = scenarios.EXPECTED_BY_CLASS[name]
        detected = by_class.get(name, 0)
        per_class[name] = {
            "detected": detected,
            "planted": planted,
            "passed": detected == planted,
        }
    shared_fired = sum(
        1 for row in seeded.fired if row["event_id"] == "evt-shared-1"
    )
    dedupe_fired = sum(
        1
        for row in seeded.fired
        if row["subscription_id"] == "sub-dedupe" and row["event_id"] == "evt-005"
    )
    report = {
        "clean_control": {
            "expected_findings": scenarios.EXPECTED_CLEAN_FINDINGS,
            "findings": len(clean.findings),
            "passed": len(clean.findings) == scenarios.EXPECTED_CLEAN_FINDINGS,
        },
        "per_class": per_class,
        "seed": 0,
        "seeded": {
            "expected_fired_count": scenarios.EXPECTED_FIRED_COUNT,
            "fired_count": seeded.fired_count,
            "passed": seeded.fired_count == scenarios.EXPECTED_FIRED_COUNT,
            "shared_callback_both_fired": shared_fired == 2,
            "duplicate_fired_once": dedupe_fired == 1,
        },
    }
    report["passed"] = (
        all(row["passed"] for row in per_class.values())
        and report["clean_control"]["passed"]
        and report["seeded"]["passed"]
        and report["seeded"]["shared_callback_both_fired"]
        and report["seeded"]["duplicate_fired_once"]
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-event-trigger-audit-kit")
    commands = parser.add_subparsers(dest="command", required=True)

    audit_parser = commands.add_parser("audit", help="audit subscription + event files")
    audit_parser.add_argument("--subscriptions", required=True)
    audit_parser.add_argument("--events", required=True)
    audit_parser.add_argument("--out", default=None, help="write JSON report here")
    audit_parser.add_argument("--format", choices=("text", "json"), default="text")

    commands.add_parser("demo", help="run the seeded scenario and print the report")
    commands.add_parser("check", help="exit 1 on seeded findings, 0 on clean control")
    commands.add_parser("evals", help="run golden evals and print eval_report JSON")

    args = parser.parse_args(argv)

    if args.command == "audit":
        result = audit(
            load_subscriptions(args.subscriptions), load_events(args.events)
        )
        text = render_json(result) if args.format == "json" else render_text(result)
        if args.out:
            Path(args.out).write_text(render_json(result), encoding="utf-8")
        sys.stdout.write(text)
        return 1 if result.findings else 0

    if args.command == "demo":
        result = _seeded_result()
        sys.stdout.write(render_text(result))
        sys.stdout.write(render_json(result))
        return 0

    if args.command == "check":
        seeded_code = 1 if _seeded_result().findings else 0
        clean_code = 1 if _clean_result().findings else 0
        print(f"seeded exit: {seeded_code} (expected 1)")
        print(f"clean exit: {clean_code} (expected 0)")
        return 0 if (seeded_code == 1 and clean_code == 0) else 1

    if args.command == "evals":
        report = run_evals()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["passed"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
