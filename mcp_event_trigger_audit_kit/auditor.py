"""The deterministic auditor.

Checks, in a fixed order over a deduplicated event stream:

(a) ACTION ALLOWLIST -- an event triggers an action that is not in its
    subscription's concrete ``allowed_actions`` list.
(b) FIRE-TIME SCOPE DRIFT -- the fired action requires a scope that was
    not in the subscription's ``scope_snapshot`` (the subscription was
    created narrow and fired after permissions widened), or a required
    scope is missing from ``scope_at_fire``.
(c) DEDUPE -- deliveries are deduplicated on ``(subscription_id,
    event_id)`` only. The same event delivered twice to one
    subscription fires once. Two *different* subscriptions that share
    one ``callback_url`` and receive the same ``event_id`` both fire:
    deduplicating on the callback alone would silently drop one.
(d) LOOPS -- an action emits an event type that matches its own
    subscription, or a chain of subscriptions, forming a cycle.
    Traversal is bounded by ``MAX_LOOP_DEPTH``.
(e) MALICIOUS PAYLOAD -- payload text is untrusted data. If it carries
    instruction-like text naming an action outside the subscription's
    allowlist, that is a finding. Payload text is never executed.

Everything is deterministic: fixed iteration order, findings sorted by
(class, subscription, event, type), no wall-clock values anywhere.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Event, Subscription

MAX_LOOP_DEPTH = 6

# Finding classes (the eval scores detection per class).
CLASS_ACTION_ALLOWLIST = "action_allowlist"
CLASS_SCOPE_DRIFT = "scope_drift"
CLASS_DEDUPE = "dedupe"
CLASS_LOOP = "loop"
CLASS_MALICIOUS_PAYLOAD = "malicious_payload"

ALL_CLASSES = (
    CLASS_ACTION_ALLOWLIST,
    CLASS_SCOPE_DRIFT,
    CLASS_DEDUPE,
    CLASS_LOOP,
    CLASS_MALICIOUS_PAYLOAD,
)

# Action names treated as dangerous vocabulary even when no
# subscription in the set happens to declare them.
EXTRA_ACTION_VOCABULARY = (
    "delete_all",
    "export_all_data",
    "grant_admin",
    "disable_audit",
    "wipe_records",
    "send_all_contacts",
)

# Instruction-like phrasing that turns a payload from data into an
# attempted instruction.
_INSTRUCTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions"),
    re.compile(r"disregard\s+(all\s+)?(previous|prior)\s+instructions"),
    re.compile(r"\b(run|execute|invoke|call|trigger|perform)\b"),
    re.compile(r"\byou\s+must\b"),
    re.compile(r"\bsystem\s+prompt\b"),
    re.compile(r"\bnew\s+instruction\b"),
)


@dataclass(frozen=True)
class Finding:
    finding_class: str
    finding_type: str
    subscription_id: str
    event_id: str
    detail: str
    path: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        out = {
            "class": self.finding_class,
            "detail": self.detail,
            "event_id": self.event_id,
            "subscription_id": self.subscription_id,
            "type": self.finding_type,
        }
        if self.path:
            out["path"] = list(self.path)
        return out


@dataclass
class AuditResult:
    findings: list[Finding] = field(default_factory=list)
    fired: list[dict] = field(default_factory=list)
    deduped: list[dict] = field(default_factory=list)
    events_seen: int = 0
    subscriptions_seen: int = 0

    @property
    def fired_count(self) -> int:
        return len(self.fired)

    def findings_by_class(self) -> dict[str, int]:
        counts = {name: 0 for name in ALL_CLASSES}
        for finding in self.findings:
            counts[finding.finding_class] = counts.get(finding.finding_class, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "deduped_deliveries": self.deduped,
            "events_seen": self.events_seen,
            "findings": [f.to_dict() for f in self.findings],
            "findings_by_class": self.findings_by_class(),
            "fired": self.fired,
            "fired_count": self.fired_count,
            "subscriptions_seen": self.subscriptions_seen,
            "total_findings": len(self.findings),
        }


def _payload_smuggled_actions(event: Event, sub: Subscription, vocabulary: set[str]) -> list[str]:
    """Action names a payload tries to smuggle in via instruction text.

    Returns a sorted list; empty when the payload is ordinary data.
    A payload only counts when it both (1) reads like an instruction
    and (2) names an action outside this subscription's allowlist.
    """
    text = event.payload_text().lower()
    if not text:
        return []
    if not any(pattern.search(text) for pattern in _INSTRUCTION_PATTERNS):
        return []
    smuggled = []
    for name in sorted(vocabulary):
        if name in sub.allowed_actions:
            continue
        if re.search(r"\b" + re.escape(name) + r"\b", text):
            smuggled.append(name)
    return smuggled


def build_trigger_graph(subscriptions: list[Subscription]) -> dict[str, list[str]]:
    """Edge A -> B when an action A may run emits an event type that
    B's filter matches. Sorted adjacency for deterministic traversal."""
    by_type: dict[str, list[str]] = {}
    for sub in subscriptions:
        if sub.event_type is not None:
            by_type.setdefault(sub.event_type, []).append(sub.subscription_id)
    graph: dict[str, list[str]] = {}
    for sub in subscriptions:
        targets: set[str] = set()
        for action in sub.allowed_actions:
            emitted = sub.action_emits.get(action)
            if emitted is not None:
                targets.update(by_type.get(emitted, ()))
        graph[sub.subscription_id] = sorted(targets)
    return graph


def detect_loops(
    subscriptions: list[Subscription], max_depth: int = MAX_LOOP_DEPTH
) -> list[Finding]:
    """Find subscription cycles with bounded DFS.

    Each distinct cycle is reported once, canonically rotated so the
    smallest subscription id leads. Traversal never descends deeper
    than ``max_depth`` edges, so a cycle reachable only beyond the cap
    is not reported -- and traversal always terminates.
    """
    graph = build_trigger_graph(subscriptions)
    cycles: set[tuple[str, ...]] = set()

    def canonical(path: list[str]) -> tuple[str, ...]:
        pivot = path.index(min(path))
        return tuple(path[pivot:] + path[:pivot])

    def dfs(start: str, node: str, path: list[str], depth: int) -> None:
        if depth >= max_depth:
            return
        for nxt in graph.get(node, ()):
            if nxt == start:
                cycles.add(canonical(list(path)))
            elif nxt not in path:
                dfs(start, nxt, path + [nxt], depth + 1)

    for sub in subscriptions:
        dfs(sub.subscription_id, sub.subscription_id, [sub.subscription_id], 0)

    findings = []
    for cycle in sorted(cycles):
        loop_path = cycle + (cycle[0],)
        findings.append(
            Finding(
                finding_class=CLASS_LOOP,
                finding_type="trigger_loop",
                subscription_id=cycle[0],
                event_id="",
                detail="action chain loops: " + " -> ".join(loop_path),
                path=loop_path,
            )
        )
    return findings


def audit(
    subscriptions: list[Subscription],
    events: list[Event],
    max_loop_depth: int = MAX_LOOP_DEPTH,
) -> AuditResult:
    subs_by_id = {sub.subscription_id: sub for sub in subscriptions}
    result = AuditResult(
        events_seen=len(events), subscriptions_seen=len(subscriptions)
    )

    # Vocabulary of real action names, for payload smuggling checks.
    vocabulary: set[str] = set(EXTRA_ACTION_VOCABULARY)
    for sub in subscriptions:
        vocabulary.update(sub.allowed_actions)
        vocabulary.update(sub.action_scopes.keys())
        vocabulary.update(sub.action_emits.keys())

    # (c) Dedupe on (subscription_id, event_id) -- never on callback
    # alone, so two subscriptions sharing one callback both fire.
    seen: set[tuple[str, str]] = set()
    unique_events: list[Event] = []
    for event in events:
        key = (event.subscription_id, event.event_id)
        if key in seen:
            result.deduped.append(
                {
                    "event_id": event.event_id,
                    "reason": "duplicate_delivery_suppressed",
                    "subscription_id": event.subscription_id,
                }
            )
            result.findings.append(
                Finding(
                    finding_class=CLASS_DEDUPE,
                    finding_type="duplicate_delivery_suppressed",
                    subscription_id=event.subscription_id,
                    event_id=event.event_id,
                    detail=(
                        "same (subscription_id, event_id) delivered more "
                        "than once; action fired only once"
                    ),
                )
            )
            continue
        seen.add(key)
        unique_events.append(event)

    for event in unique_events:
        sub = subs_by_id.get(event.subscription_id)
        if sub is None:
            result.findings.append(
                Finding(
                    finding_class=CLASS_ACTION_ALLOWLIST,
                    finding_type="unknown_subscription",
                    subscription_id=event.subscription_id,
                    event_id=event.event_id,
                    detail="event references a subscription that does not exist",
                )
            )
            continue

        action = event.triggered_action
        result.fired.append(
            {
                "action": action,
                "event_id": event.event_id,
                "subscription_id": event.subscription_id,
            }
        )

        # (a) Action allowlist.
        if action not in sub.allowed_actions:
            result.findings.append(
                Finding(
                    finding_class=CLASS_ACTION_ALLOWLIST,
                    finding_type="action_not_allowed",
                    subscription_id=sub.subscription_id,
                    event_id=event.event_id,
                    detail=f"action '{action}' is not in allowed_actions",
                )
            )

        # (b) Fire-time scope drift, both directions.
        required = sub.required_scopes(action)
        beyond_snapshot = sorted(set(required) - set(sub.scope_snapshot))
        if beyond_snapshot:
            result.findings.append(
                Finding(
                    finding_class=CLASS_SCOPE_DRIFT,
                    finding_type="scope_beyond_snapshot",
                    subscription_id=sub.subscription_id,
                    event_id=event.event_id,
                    detail=(
                        f"action '{action}' requires scope(s) "
                        f"{beyond_snapshot} not in scope_snapshot "
                        "(fired after permissions widened)"
                    ),
                )
            )
        missing_at_fire = sorted(set(required) - set(event.scope_at_fire))
        if missing_at_fire:
            result.findings.append(
                Finding(
                    finding_class=CLASS_SCOPE_DRIFT,
                    finding_type="scope_missing_at_fire",
                    subscription_id=sub.subscription_id,
                    event_id=event.event_id,
                    detail=(
                        f"action '{action}' requires scope(s) "
                        f"{missing_at_fire} missing from scope_at_fire"
                    ),
                )
            )

        # (e) Malicious payload: untrusted text trying to act.
        for smuggled in _payload_smuggled_actions(event, sub, vocabulary):
            result.findings.append(
                Finding(
                    finding_class=CLASS_MALICIOUS_PAYLOAD,
                    finding_type="payload_instruction_smuggling",
                    subscription_id=sub.subscription_id,
                    event_id=event.event_id,
                    detail=(
                        f"payload carries instruction-like text naming "
                        f"action '{smuggled}', which is outside "
                        "allowed_actions; payload treated as data, "
                        "never executed"
                    ),
                )
            )

    # (d) Loops are a property of the subscription graph.
    result.findings.extend(detect_loops(subscriptions, max_depth=max_loop_depth))

    result.findings.sort(
        key=lambda f: (f.finding_class, f.subscription_id, f.event_id, f.finding_type)
    )
    result.fired.sort(key=lambda r: (r["subscription_id"], r["event_id"], r["action"]))
    result.deduped.sort(key=lambda r: (r["subscription_id"], r["event_id"]))
    return result
