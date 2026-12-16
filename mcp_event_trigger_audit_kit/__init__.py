"""Deterministic auditor for MCP event-trigger subscriptions.

This kit never connects to an MCP server and never runs a live agent.
It audits a subscription spec plus a synthetic event stream and reports
what *would* have gone wrong: actions outside an allowlist, fire-time
scope drift, duplicate deliveries, trigger loops, and payloads that try
to smuggle instructions into an event.
"""

from .auditor import AuditResult, audit
from .models import Event, Subscription

__all__ = ["AuditResult", "Event", "Subscription", "audit"]
__version__ = "1.0.0"
