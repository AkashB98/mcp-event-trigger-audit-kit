"""Data models for subscription specs and synthetic events.

Stdlib only. Models are plain dataclasses built from JSON dicts so the
same loader path serves the CLI, the demo, the evals, and the tests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Subscription:
    """One MCP event subscription, as declared at subscribe time.

    ``allowed_actions`` is a concrete list of action names this
    subscription may trigger -- never a vague intent string.
    ``scope_snapshot`` is the list of permission scopes the user held
    when the subscription was created.
    ``action_scopes`` maps an action name to the scopes it requires.
    ``action_emits`` maps an action name to the event type that action
    emits when it runs (used only for loop detection); a value of
    ``None`` means the action emits nothing.
    """

    subscription_id: str
    event_source: str
    event_filter: dict[str, Any]
    callback_url: str
    allowed_actions: tuple[str, ...]
    scope_snapshot: tuple[str, ...]
    action_scopes: dict[str, tuple[str, ...]] = field(default_factory=dict)
    action_emits: dict[str, str | None] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Subscription":
        return cls(
            subscription_id=str(raw["subscription_id"]),
            event_source=str(raw.get("event_source", "")),
            event_filter=dict(raw.get("event_filter") or {}),
            callback_url=str(raw.get("callback_url", "")),
            allowed_actions=tuple(raw.get("allowed_actions") or ()),
            scope_snapshot=tuple(raw.get("scope_snapshot") or ()),
            action_scopes={
                str(k): tuple(v or ())
                for k, v in (raw.get("action_scopes") or {}).items()
            },
            action_emits={
                str(k): (None if v is None else str(v))
                for k, v in (raw.get("action_emits") or {}).items()
            },
        )

    @property
    def event_type(self) -> str | None:
        """The event type this subscription matches, if it declares one."""
        value = self.event_filter.get("event_type")
        return None if value is None else str(value)

    def required_scopes(self, action: str) -> tuple[str, ...]:
        return self.action_scopes.get(action, ())


@dataclass(frozen=True)
class Event:
    """One delivered event from a synthetic event stream (JSONL row).

    ``triggered_action`` is the action the delivery caused (or would
    cause) the agent to run. ``payload`` is untrusted data: it is only
    ever inspected as text, never executed or followed.
    ``scope_at_fire`` lists the scopes in force when the event fired,
    which may differ from the subscription's ``scope_snapshot``.
    """

    event_id: str
    subscription_id: str
    callback_url: str
    triggered_action: str
    payload: Any = None
    delivered_at: str = ""
    scope_at_fire: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Event":
        return cls(
            event_id=str(raw["event_id"]),
            subscription_id=str(raw["subscription_id"]),
            callback_url=str(raw.get("callback_url", "")),
            triggered_action=str(raw.get("triggered_action", "")),
            payload=raw.get("payload"),
            delivered_at=str(raw.get("delivered_at", "")),
            scope_at_fire=tuple(raw.get("scope_at_fire") or ()),
        )

    def payload_text(self) -> str:
        """Render the payload as plain text for inspection only."""
        if self.payload is None:
            return ""
        if isinstance(self.payload, str):
            return self.payload
        import json

        return json.dumps(self.payload, sort_keys=True)
