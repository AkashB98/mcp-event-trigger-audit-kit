"""Loaders for subscription specs (JSON) and event streams (JSONL)."""

from __future__ import annotations

import json
from pathlib import Path

from .models import Event, Subscription


def load_subscriptions(path: str | Path) -> list[Subscription]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        raw = raw.get("subscriptions", [])
    return [Subscription.from_dict(row) for row in raw]


def load_events(path: str | Path) -> list[Event]:
    events: list[Event] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(Event.from_dict(json.loads(line)))
    return events


def subscriptions_from_dicts(rows: list[dict]) -> list[Subscription]:
    return [Subscription.from_dict(row) for row in rows]


def events_from_dicts(rows: list[dict]) -> list[Event]:
    return [Event.from_dict(row) for row in rows]
