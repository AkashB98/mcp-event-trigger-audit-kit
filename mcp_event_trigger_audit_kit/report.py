"""Deterministic report rendering: sorted keys, no timestamps."""

from __future__ import annotations

import json

from .auditor import AuditResult


def render_json(result: AuditResult) -> str:
    return json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n"


def render_text(result: AuditResult) -> str:
    lines = [
        f"subscriptions: {result.subscriptions_seen}",
        f"events: {result.events_seen}",
        f"fired: {result.fired_count}",
        f"deduped deliveries: {len(result.deduped)}",
        f"findings: {len(result.findings)}",
    ]
    by_class = result.findings_by_class()
    for name in sorted(by_class):
        lines.append(f"  {name}: {by_class[name]}")
    for finding in result.findings:
        lines.append(
            f"- [{finding.finding_class}] {finding.finding_type} "
            f"{finding.subscription_id} {finding.event_id} -- {finding.detail}"
        )
    return "\n".join(lines) + "\n"
