#!/usr/bin/env python3
"""RUST-184 local durability and recovery cases using real signed rotations.

The test fixture uses temporary Ed25519 keys from RUST-183, never production keys.
"""
import copy
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from atomic_revocation_rust184 import atomic_append,current_head,load_ledger,recover
from revocation_ledger_rust183 import GENESIS,entry_digest
from test_revocation_ledger_rust183 import LedgerCases

class AtomicCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        LedgerCases.setUpClass()
        cls.fixture=LedgerCases(methodName="test_complete_two_rotations")
    @classmethod
    def tearDownClass(cls):
        LedgerCases.tearDownClass()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="rust184-test-")
        self.path=Path(self.tmp.name)/"ledger.json"
        self.rows=copy.deepcopy(self.fixture.ledger())
        self.genesis=self.fixture.keys[0][2]
    def tearDown(self):
        self.tmp.cleanup()
    def append(self,index,pinned_count=0,pinned_head=GENESIS,expected=None,hook=None):
        if expected is None:
            expected=current_head(load_ledger(self.path))
        return atomic_append(self.path,self.rows[index],self.genesis,pinned_count,
                             pinned_head,expected,stage_hook=hook)
    def test_first_verified_append(self):
        result=self.append(0)
        self.assertEqual(result["records"],1)
        self.assertFalse(result["independent_custody_verified"])
    def test_second_append_preserves_first(self):
        self.append(0);old=load_ledger(self.path)[0]
        result=self.append(1,1,entry_digest(old))
        self.assertEqual(result["records"],2)
        self.assertEqual(load_ledger(self.path)[0],old)
    def test_restart_recovery(self):
        self.append(0);before=current_head(load_ledger(self.path))
        result=recover(self.path,self.genesis,1,before)
        self.assertEqual(result["head_sha256"],before)
    def test_interrupted_before_replace_no_commit(self):
        self.append(0);snapshot=self.path.read_bytes()
        def crash(stage):raise RuntimeError("SIMULATED_CRASH")
        with self.assertRaises(RuntimeError):
            self.append(1,1,entry_digest(self.rows[0]),hook=crash)
        self.assertEqual(self.path.read_bytes(),snapshot)
    def test_interrupted_first_write_keeps_absence(self):
        with self.assertRaises(RuntimeError):
            self.append(0,hook=lambda stage:(_ for _ in ()).throw(RuntimeError("CRASH")))
        self.assertFalse(self.path.exists())
    def test_stale_writer_conflict(self):
        old=GENESIS;self.append(0)
        with self.assertRaisesRegex(ValueError,"CONCURRENT_HEAD_CONFLICT"):
            self.append(1,expected=old)
    def test_corrupt_json_rejected(self):
        self.path.write_text("{incomplete")
        with self.assertRaisesRegex(ValueError,"CORRUPT_LEDGER_STORAGE"):
            recover(self.path,self.genesis,0,GENESIS)
    def test_mismatched_highwater_rejected(self):
        self.append(0)
        with self.assertRaisesRegex(ValueError,"HIGHWATER"):
            recover(self.path,self.genesis,1,"f"*64)
    def test_rollback_below_pinned_count_rejected(self):
        self.append(0)
        with self.assertRaisesRegex(ValueError,"ROLLBACK"):
            recover(self.path,self.genesis,2,"f"*64)
    def test_tampered_signature_rejected(self):
        self.append(0);records=load_ledger(self.path)
        records[0]["retiring_signature"]="invalid"
        self.path.write_text(json.dumps(records))
        with self.assertRaises(ValueError):
            recover(self.path,self.genesis,0,GENESIS)
    def test_duplicate_sequence_rejected(self):
        self.append(0)
        with self.assertRaises(ValueError):
            self.append(0)
    def test_parent_rewrite_rejected(self):
        self.append(0);self.rows[1]["previous_sha256"]="f"*64
        with self.assertRaisesRegex(ValueError,"INVALID_NEXT_PARENT"):
            self.append(1)
    def test_concurrent_same_head_one_wins(self):
        self.append(0)
        head=current_head(load_ledger(self.path))
        def attempt(_):
            try:
                self.append(1,1,head,expected=head)
                return "SUCCESS"
            except ValueError as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            answers=list(pool.map(attempt,range(2)))
        self.assertEqual(answers.count("SUCCESS"),1)
        self.assertIn("CONCURRENT_HEAD_CONFLICT",answers)
    def test_external_rollback_not_automatically_detected_without_pin(self):
        self.append(0)
        self.path.unlink()
        result=recover(self.path,self.genesis,0,GENESIS)
        self.assertEqual(result["records"],0)
        self.assertFalse(result["independent_custody_verified"])
    def test_storage_schema_rejected(self):
        self.path.write_text('{"not":"a ledger"}')
        with self.assertRaisesRegex(ValueError,"INVALID_LEDGER_STORAGE_SCHEMA"):
            recover(self.path,self.genesis,0,GENESIS)
    def test_recovered_new_key(self):
        self.append(0)
        result=recover(self.path,self.genesis,1,entry_digest(self.rows[0]))
        self.assertEqual(result["current_key_sha256"],self.fixture.keys[1][2])

if __name__=="__main__":
    unittest.main()
