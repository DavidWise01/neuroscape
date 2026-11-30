#!/usr/bin/env python3
"""RUST-185: subprocess recovery, abrupt termination, and pinned rollback tests."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from atomic_revocation_rust184 import load_ledger
from revocation_ledger_rust183 import GENESIS, entry_digest
from test_revocation_ledger_rust183 import LedgerCases

WORKER=Path(__file__).resolve().with_name("cross_process_recovery_rust185.py")

class ProcessRecoveryCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        LedgerCases.setUpClass()
        cls.fixture=LedgerCases(methodName="test_complete_two_rotations")
    @classmethod
    def tearDownClass(cls):
        LedgerCases.tearDownClass()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rust185-test-")
        self.base=Path(self.temp.name)
        self.ledger=self.base/"ledger.json"
        self.pin=self.base/"pin.json"
        self.entry=self.base/"entry.json"
        self.rows=copy.deepcopy(self.fixture.ledger())
        self.key=self.fixture.keys[0][2]
        self.set_pin(0,GENESIS)
    def tearDown(self):
        self.temp.cleanup()
    def set_pin(self,count,head):
        self.pin.write_text(json.dumps({"schema":"rust185-highwater-v1","records":count,
                           "head_sha256":head,"genesis_key_sha256":self.key}))
    def call(self,operation,entry_index=None,expected_head=GENESIS):
        args=[sys.executable,str(WORKER),operation,"--ledger",str(self.ledger),
              "--pin",str(self.pin)]
        if entry_index is not None:
            self.entry.write_text(json.dumps(self.rows[entry_index]))
            args.extend(["--entry",str(self.entry),"--expected-head",expected_head])
        return subprocess.run(args,capture_output=True,text=True,timeout=20)
    def first(self):
        result=self.call("append",0)
        self.assertEqual(result.returncode,0,result.stderr)
        return entry_digest(self.rows[0])
    def test_empty_recovery_from_fresh_process(self):
        result=self.call("recover")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout.splitlines()[0])["records"],0)
    def test_append_and_fresh_process_recovery(self):
        head=self.first()
        self.set_pin(1,head)
        result=self.call("recover")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout.splitlines()[0])["head_sha256"],head)
    def test_crash_before_replace_keeps_history(self):
        head=self.first();self.set_pin(1,head)
        before=self.ledger.read_bytes()
        result=self.call("crash-before-replace",1,head)
        self.assertEqual(result.returncode,71,result.stderr)
        self.assertEqual(self.ledger.read_bytes(),before)
        self.assertEqual(self.call("recover").returncode,0)
    def test_crash_before_first_replace_no_commit(self):
        result=self.call("crash-before-replace",0)
        self.assertEqual(result.returncode,71,result.stderr)
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.call("recover").returncode,0)
    def test_resume_after_crash_commits(self):
        head=self.first();self.set_pin(1,head)
        self.assertEqual(self.call("crash-before-replace",1,head).returncode,71)
        result=self.call("append",1,head)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(load_ledger(self.ledger)),2)
    def test_two_writers_only_one_commits(self):
        head=self.first();self.set_pin(1,head)
        # Both workers share the same expected parent and signed record.
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _ :self.call("append",1,head),range(2)))
        self.assertEqual([r.returncode for r in results].count(0),1)
        self.assertEqual(len(load_ledger(self.ledger)),2)
    def test_rollback_detected_with_prior_pin(self):
        head=self.first();self.set_pin(1,head)
        self.ledger.unlink()
        result=self.call("recover")
        self.assertNotEqual(result.returncode,0)
        self.assertIn("MISSING_PINNED_HISTORY",result.stderr)
    def test_forged_pin_rejected(self):
        self.first();self.set_pin(1,"f"*64)
        result=self.call("recover")
        self.assertNotEqual(result.returncode,0)
        self.assertIn("PINNED_HIGHWATER_REPLACED",result.stderr)
    def test_corrupt_pin_rejected(self):
        self.pin.write_text("{broken")
        result=self.call("recover")
        self.assertNotEqual(result.returncode,0)
        self.assertIn("CORRUPT_HIGHWATER_PIN",result.stderr)
    def test_missing_pin_rejected(self):
        self.pin.unlink()
        result=self.call("recover")
        self.assertNotEqual(result.returncode,0)
        self.assertIn("MISSING_PRIOR_HIGHWATER_PIN",result.stderr)
    def test_source_ledger_corruption_rejected(self):
        self.first();self.ledger.write_text("[corrupted")
        result=self.call("recover")
        self.assertNotEqual(result.returncode,0)
        self.assertIn("CORRUPT_LEDGER_STORAGE",result.stderr)
    def test_wrong_genesis_key_rejected(self):
        self.first();self.key="0"*64;self.set_pin(0,GENESIS)
        self.assertNotEqual(self.call("recover").returncode,0)
    def test_stale_expected_head_rejected(self):
        head=self.first();self.set_pin(1,head)
        result=self.call("append",1,GENESIS)
        self.assertNotEqual(result.returncode,0)
        self.assertIn("CONCURRENT_HEAD_CONFLICT",result.stderr)
    def test_local_pin_alone_does_not_establish_custody(self):
        self.first();self.set_pin(1,entry_digest(self.rows[0]))
        result=self.call("recover")
        payload=json.loads(result.stdout.splitlines()[0])
        self.assertFalse(payload["external_rollback_protection_verified"])
        self.assertFalse(payload["independent_custody_verified"])
    def test_append_rejects_invalid_new_signature(self):
        head=self.first();self.set_pin(1,head)
        self.rows[1]["replacement_signature"]="fake"
        result=self.call("append",1,head)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(len(load_ledger(self.ledger)),1)
if __name__=="__main__":
    unittest.main()
