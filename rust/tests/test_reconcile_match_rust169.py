#!/usr/bin/env python3
"""RUST-169: negative source-identity and browser receipt qualification tests.

Synthetic fixtures only; PASS here does not demonstrate a completed browser game.
"""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from reconcile_match_rust168 import verify
from cabinet_progress_rust172 import ProgressMonitor

COMMIT = "a" * 40
SOURCE = b"<html>original arcade invariant</html>"
BASE = {
    "phase": "RUST-168",
    "source_commit": COMMIT,
    "arcade_source_sha256": hashlib.sha256(SOURCE).hexdigest(),
    "status": "PASS_LOCAL_CHROMIUM_COMPLETE_MATCH",
    "mode": "bot-versus-bot",
    "real_player_turn_observed": True,
    "real_cpu_turn_observed": True,
    "natural_terminal_observed": True,
    "winner": "DRAW",
    "max_observed_turn": 2,
    "observer_samples": 3,
    "live_pages_verified": False,
    "independent_custody_verified": False,
    "browser_errors": [],
    "restart_after_terminal_verified": True,
    "progress_monitor": {},
    "pre_restart_trace_chain_sha256": "",
}

class ReceiptCases(unittest.TestCase):
    def run_case(self, update=None, expected_pass=False, identity=COMMIT, source=SOURCE):
        monitor=ProgressMonitor()
        for i in range(3):
            monitor.observe(float(i),{"turn":f"TURN {i+1} / PLAYER","rhythm":"phase-0",
                                     "active":"p","event":str(i),"result":""})
        proof=monitor.summary(3)
        record = {**BASE, "progress_monitor":proof,
                  "pre_restart_trace_chain_sha256":proof["trace_chain_sha256"], **(update or {})}
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            receipt = folder / "evidence.json"
            arcade = folder / "index.html"
            receipt.write_text(json.dumps(record), encoding="utf-8")
            arcade.write_bytes(source)
            if expected_pass:
                self.assertEqual(verify(receipt, arcade, identity), record)
            else:
                with self.assertRaises(ValueError):
                    verify(receipt, arcade, identity)

    def test_valid_synthetic_receipt(self):
        self.run_case(expected_pass=True)
    def test_wrong_commit(self):
        self.run_case(identity="b" * 40)
    def test_changed_arcade_bytes(self):
        self.run_case(source=b"changed arcade")
    def test_missing_cpu_turn(self):
        self.run_case({"real_cpu_turn_observed": False})
    def test_missing_player_turn(self):
        self.run_case({"real_player_turn_observed": False})
    def test_no_terminal(self):
        self.run_case({"natural_terminal_observed": False})
    def test_fake_winner(self):
        self.run_case({"winner": "INJECTED"})
    def test_short_trace(self):
        self.run_case({"max_observed_turn": 1})
    def test_pages_overclaim(self):
        self.run_case({"live_pages_verified": True})
    def test_browser_exception(self):
        self.run_case({"browser_errors": ["uncaught exception"]})
    def test_restart_not_verified(self):
        self.run_case({"restart_after_terminal_verified": False})
    def test_trace_mismatch(self):
        self.run_case({"pre_restart_trace_chain_sha256": "b" * 64})
    def test_missing_progress_trace(self):
        self.run_case({"progress_monitor": None})
    def test_status_hold(self):
        self.run_case({"status": "HOLD"})
    def test_no_custody_overclaim(self):
        self.run_case({"independent_custody_verified": True})

if __name__ == "__main__":
    unittest.main()
