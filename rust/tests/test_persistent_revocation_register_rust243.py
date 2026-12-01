#!/usr/bin/env python3
"""RUST-243 restart, atomic crash, revocation cutoff and highwater tests."""
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path
from persistent_revocation_register_rust243 import (
    GENESIS,record,digest,append,inspect,qualify_successor)

def race_worker(path,entry,q):
    try:
        append(path,entry,GENESIS,0);q.put("COMMITTED")
    except ValueError as exc:q.put(str(exc))

class PersistentRevocationCases(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rust243-")
        self.path=Path(self.temp.name)/"register.json"
        self.key="1"*64
    def tearDown(self):self.temp.cleanup()
    def first(self):
        entry=record(1,GENESIS,self.key,3,"a"*64)
        append(self.path,entry,GENESIS,0)
        return entry,digest(entry)
    def test_genesis_recovery(self):
        self.assertEqual(inspect(self.path,GENESIS,0)["generation"],0)
    def test_one_revocation_survives_restart(self):
        entry,head=self.first()
        self.assertEqual(inspect(self.path,head,1)["entries"],[entry])
    def test_recovery_never_authorized(self):
        _,head=self.first()
        x=inspect(self.path,head,1)
        self.assertFalse(x["recovery_authorized"])
        self.assertFalse(x["successor_authorized"])
    def test_stale_head_rejected(self):
        self.first()
        with self.assertRaisesRegex(ValueError,"RUST243_STALE_STARTING_REGISTER"):
            append(self.path,record(1,GENESIS,"2"*64,4,"b"*64),GENESIS,0)
    def test_crash_before_replace_preserves_previous(self):
        _,head=self.first()
        before=self.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"RUST243_INJECTED_PRE_REPLACE"):
            append(self.path,record(2,head,"2"*64,4,"b"*64),head,1,"before_replace")
        self.assertEqual(before,self.path.read_bytes())
    def test_crash_after_replace_visible(self):
        _,head=self.first()
        second=record(2,head,"2"*64,4,"b"*64)
        with self.assertRaisesRegex(RuntimeError,"RUST243_INJECTED_POST_REPLACE"):
            append(self.path,second,head,1,"after_replace")
        self.assertEqual(inspect(self.path,digest(second),2)["generation"],2)
    def test_external_highwater_rollback_detected(self):
        self.first()
        with self.assertRaisesRegex(ValueError,"RUST243_EXTERNAL_HIGHWATER_CONFLICT"):
            inspect(self.path,GENESIS,0)
    def test_external_generation_rollback_detected(self):
        _,head=self.first()
        with self.assertRaisesRegex(ValueError,"RUST243_EXTERNAL_GENERATION_CONFLICT"):
            inspect(self.path,head,0)
    def test_corrupt_json_quarantined(self):
        self.path.write_bytes(b"{unclosed")
        with self.assertRaisesRegex(ValueError,"RUST243_REGISTER_CORRUPTED"):
            inspect(self.path)
    def test_forged_ancestry_detected(self):
        self.first();data=json.loads(self.path.read_text())
        data["entries"][0]["previous_head_sha256"]="f"*64
        self.path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,"RUST243_REVOCATION_ANCESTRY_CONFLICT"):
            inspect(self.path)
    def test_duplicate_revocation_key_rejected(self):
        _,head=self.first()
        with self.assertRaisesRegex(ValueError,"RUST243_DUPLICATE_REVOKED_KEY"):
            append(self.path,record(2,head,self.key,5,"b"*64),head,1)
    def test_reused_challenge_rejected(self):
        _,head=self.first()
        with self.assertRaisesRegex(ValueError,"RUST243_REPLAYED_CHALLENGE"):
            append(self.path,record(2,head,"2"*64,5,"a"*64),head,1)
    def test_revocation_effective_sequence_inclusive(self):
        _,head=self.first()
        x=qualify_successor(self.path,head,1,self.key,3,"0"*64)
        self.assertEqual(x["status"],"HOLD_RUST243_REVOKED_SUCCESSOR_REJECTED")
    def test_before_cutoff_still_no_admission(self):
        _,head=self.first()
        x=qualify_successor(self.path,head,1,self.key,2,"0"*64)
        self.assertEqual(x["status"],"HOLD_RUST243_INDEPENDENT_SUCCESSOR_ADMISSION_UNPROVEN")
        self.assertFalse(x["successor_authorized"])
    def test_non_revoked_still_no_admission(self):
        _,head=self.first()
        x=qualify_successor(self.path,head,1,"f"*64,20,"0"*64)
        self.assertFalse(x["successor_authorized"])
    def test_competing_processes_only_one_succeeds(self):
        one=record(1,GENESIS,"1"*64,3,"a"*64)
        two=record(1,GENESIS,"2"*64,3,"b"*64)
        q=multiprocessing.Queue()
        proc=[multiprocessing.Process(target=race_worker,args=(str(self.path),item,q))
              for item in (one,two)]
        for p in proc:p.start()
        for p in proc:p.join(10)
        self.assertTrue(all(p.exitcode==0 for p in proc))
        self.assertEqual(sorted(q.get(timeout=3) for _ in proc),
                         ["COMMITTED","RUST243_STALE_STARTING_REGISTER"])
        self.assertEqual(inspect(self.path)["generation"],1)
    def test_no_temp_left_after_precommit_failure(self):
        _,head=self.first()
        with self.assertRaises(RuntimeError):
            append(self.path,record(2,head,"2"*64,4,"b"*64),head,1,"before_replace")
        self.assertFalse(list(self.path.parent.glob(".rust243-*.tmp")))

if __name__=="__main__":unittest.main()
