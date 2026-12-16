import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mcp_event_trigger_audit_kit.cli import run_evals


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "mcp_event_trigger_audit_kit", *args],
        cwd=ROOT, capture_output=True, text=True,
    )


class CliTests(unittest.TestCase):
    def test_audit_seeded_fixtures_exits_1(self):
        proc = run_cli("audit", "--subscriptions", "fixtures/seeded_subscriptions.json",
                       "--events", "fixtures/seeded_events.jsonl")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_audit_clean_fixtures_exits_0(self):
        proc = run_cli("audit", "--subscriptions", "fixtures/clean_subscriptions.json",
                       "--events", "fixtures/clean_events.jsonl")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_demo_runs(self):
        proc = run_cli("demo")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("findings: 7", proc.stdout)

    def test_check_runs(self):
        proc = run_cli("check")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("seeded exit: 1", proc.stdout)
        self.assertIn("clean exit: 0", proc.stdout)


class EvalTests(unittest.TestCase):
    def test_evals_pass(self):
        report = run_evals()
        self.assertTrue(report["passed"], json.dumps(report, indent=2))

    def test_eval_report_is_deterministic(self):
        first = json.dumps(run_evals(), indent=2, sort_keys=True)
        second = json.dumps(run_evals(), indent=2, sort_keys=True)
        self.assertEqual(first, second)
        self.assertNotIn("2026-12", first)  # no wall-clock timestamps

    def test_committed_eval_report_matches(self):
        committed = (ROOT / "eval_report.json").read_text(encoding="utf-8")
        fresh = json.dumps(run_evals(), indent=2, sort_keys=True) + "\n"
        self.assertEqual(committed, fresh)


if __name__ == "__main__":
    unittest.main()
