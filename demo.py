#!/usr/bin/env python3
"""Run the seeded scenario and print the audit report."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_event_trigger_audit_kit.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["demo"]))
