#!/usr/bin/env python3
"""RUST-167 negative qualification cases; synthetic receipts, not CI execution evidence."""
import json
import tempfile
import unittest
from pathlib import Path
from reconcile_cabinet_rust167 import verify

COMMIT = "a" * 40
BASE = {
    "phase": "RUST-166", "source_commit": COMMIT,
    "status": "PASS_LOCAL_CHROMIUM_GATE", "real_cpu_turn_observed": True,
    "completed_match_observed": False, "live_pages_verified": False,
    "native_rust_verified": False,
    "display_fixture_scope": ["cpu", "terminal", "invalid"]
}

class ReceiptTests(unittest.TestCase):
    def check(self, data, should_pass=True, expected=COMMIT):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "receipt.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            if should_pass:
                self.assertEqual(verify(path, expected), data)
            else:
                with self.assertRaises(ValueError):
                    verify(path, expected)

    def test_valid_local_receipt(self):
        self.check(dict(BASE))
    def test_wrong_phase(self):
        self.check({**BASE, "phase": "RUST-165"}, False)
    def test_stale_commit(self):
        self.check({**BASE, "source_commit": "b" * 40}, False)
    def test_missing_commit_identity(self):
        self.check(dict(BASE), False, "")
    def test_failed_chromium(self):
        self.check({**BASE, "status": "HOLD"}, False)
    def test_cpu_unobserved(self):
        self.check({**BASE, "real_cpu_turn_observed": False}, False)
    def test_forged_live_pages(self):
        self.check({**BASE, "live_pages_verified": True}, False)
    def test_natural_match_claim(self):
        self.check({**BASE, "completed_match_observed": True}, False)
    def test_native_rust_claim(self):
        self.check({**BASE, "native_rust_verified": True}, False)
    def test_missing_fixture_scope(self):
        self.check({**BASE, "display_fixture_scope": ["terminal"]}, False)

if __name__ == "__main__":
    unittest.main()
