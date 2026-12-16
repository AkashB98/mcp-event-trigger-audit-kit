#!/usr/bin/env python3
"""Golden evals: score detection per finding class on the seeded
scenario, verify the clean control, and write eval_report.json.

Output is deterministic: fixed seed, sorted keys, no timestamps, so
eval_report.json is byte-stable across runs.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_event_trigger_audit_kit.cli import run_evals

if __name__ == "__main__":
    report = run_evals()
    out = Path(__file__).resolve().parent / "eval_report.json"
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    raise SystemExit(0 if report["passed"] else 1)
