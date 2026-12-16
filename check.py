#!/usr/bin/env python3
"""Exit-code check: 1 on the seeded scenario (findings present),
0 on the clean control. This script itself exits 0 only when both
behave as expected; run the CLI directly to get the raw codes:

    python3 -m mcp_event_trigger_audit_kit audit \\
        --subscriptions fixtures/seeded_subscriptions.json \\
        --events fixtures/seeded_events.jsonl   # exits 1
    python3 -m mcp_event_trigger_audit_kit audit \\
        --subscriptions fixtures/clean_subscriptions.json \\
        --events fixtures/clean_events.jsonl     # exits 0
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_event_trigger_audit_kit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["check"]))
