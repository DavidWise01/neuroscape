#!/usr/bin/env python3
"""RUST-236 local atomic consumption crash/restart and highwater regression."""
import json
import multiprocessing
import tempfile
import unittest
from pathlib import Path
from atomic_consumption_store_rust236 import GENESIS, append, inspect, digest

def worker(path,entry,head,issued,queue):
    try:
        append(path,entry,head,issued)
        queue.put("COMMITTED")
    except ValueError as exc:
        queue.put(str(exc))

class AtomicConsumptionCases(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="rust236-")
        self.path=Path(self.temp.name)/"consumption.json"
        self.issued={}
    def tearDown(self):self.temp.cleanup()
    def entry(self,n,parent):
        challenge=format(n,"064x")
        issue=format(n+100,"064x")
        custodian="custodian-"+str(n)
        self.issued[challenge]=(issue,custodian)
        return {"sequence":n,"prior_receipt_sha256":parent,
                "issuance_sha256":issue,"challenge_sha256":challenge,
                "custodian_id":custodian,"action":"CONSUME"}
    def write_first(self):
        record=self.entry(1,GENESIS)
        append(self.path,record,GENESIS,self.issued)
        return record,digest(record)
    def test_atomic_append_persists_after_reopen(self):
        entry,head=self.write_first()
        r=inspect(self.path,head,1)
        self.assertEqual(r["ledger"],[entry])
        self.assertFalse(r["recovery_authorized"])
    def test_missing_file_is_genesis(self):
        self.assertEqual(inspect(self.path,GENESIS,0)["generation"],0)
    def test_stale_starting_inventory_rejected(self):
        self.write_first()
        with self.assertRaisesRegex(ValueError,"RUST236_STALE_STARTING_HEAD"):
            append(self.path,self.entry(2,GENESIS),GENESIS,self.issued)
    def test_crash_before_replace_preserves_old_bytes(self):
        _,head=self.write_first()
        before=self.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"RUST236_INJECTED_PRE_REPLACE"):
            append(self.path,self.entry(2,head),head,self.issued,"before_replace")
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(inspect(self.path)["head_sha256"],head)
    def test_crash_after_replace_is_discoverable(self):
        _,head=self.write_first()
        second=self.entry(2,head)
        with self.assertRaisesRegex(RuntimeError,"RUST236_INJECTED_POST_REPLACE"):
            append(self.path,second,head,self.issued,"after_replace")
        self.assertEqual(inspect(self.path,digest(second),2)["generation"],2)
    def test_recovery_detects_external_rollback(self):
        self.write_first()
        with self.assertRaisesRegex(ValueError,"RUST236_EXTERNAL_HIGHWATER_CONFLICT"):
            inspect(self.path,GENESIS,0)
    def test_recovery_detects_external_generation(self):
        _,head=self.write_first()
        with self.assertRaisesRegex(ValueError,"RUST236_EXTERNAL_GENERATION_CONFLICT"):
            inspect(self.path,head,2)
    def test_corrupt_json_rejected(self):
        self.path.write_bytes(b"{broken")
        with self.assertRaisesRegex(ValueError,"RUST236_CORRUPT_STORE"):
            inspect(self.path)
    def test_tampered_ancestry_rejected(self):
        self.write_first()
        obj=json.loads(self.path.read_text())
        obj["ledger"][0]["prior_receipt_sha256"]="f"*64
        self.path.write_text(json.dumps(obj))
        with self.assertRaisesRegex(ValueError,"RUST236_LEDGER_ANCESTRY_CONFLICT"):
            inspect(self.path)
    def test_replayed_challenge_rejected(self):
        _,head=self.write_first()
        duplicate=self.entry(2,head)
        duplicate["challenge_sha256"]=format(1,"064x")
        duplicate["issuance_sha256"]=format(101,"064x")
        duplicate["custodian_id"]="custodian-1"
        with self.assertRaisesRegex(ValueError,"RUST236_DUPLICATE_CONSUMPTION"):
            append(self.path,duplicate,head,self.issued)
    def test_unissued_challenge_rejected(self):
        _,head=self.write_first()
        e=self.entry(2,head)
        self.issued.pop(e["challenge_sha256"])
        with self.assertRaisesRegex(ValueError,"RUST236_ISSUANCE_BINDING_CONFLICT"):
            append(self.path,e,head,self.issued)
    def test_wrong_issued_identity_rejected(self):
        _,head=self.write_first()
        e=self.entry(2,head)
        self.issued[e["challenge_sha256"]]=("f"*64,"different")
        with self.assertRaisesRegex(ValueError,"RUST236_ISSUANCE_BINDING_CONFLICT"):
            append(self.path,e,head,self.issued)
    def test_tampered_generation_rejected(self):
        self.write_first()
        obj=json.loads(self.path.read_text());obj["generation"]=3
        self.path.write_text(json.dumps(obj))
        with self.assertRaisesRegex(ValueError,"RUST236_INVALID_STORE"):
            inspect(self.path)
    def test_concurrent_same_head_only_one_commits(self):
        e1=self.entry(1,GENESIS)
        e2=dict(e1,challenge_sha256="f"*64,issuance_sha256="e"*64,custodian_id="other")
        self.issued[e2["challenge_sha256"]]=(e2["issuance_sha256"],e2["custodian_id"])
        q=multiprocessing.Queue()
        args=[(str(self.path),e,GENESIS,self.issued,q) for e in (e1,e2)]
        processes=[multiprocessing.Process(target=worker,args=a) for a in args]
        for p in processes:p.start()
        for p in processes:p.join(timeout=10)
        self.assertTrue(all(p.exitcode==0 for p in processes))
        states=sorted([q.get(timeout=5) for _ in processes])
        self.assertEqual(states,["COMMITTED","RUST236_STALE_STARTING_HEAD"])
        self.assertEqual(inspect(self.path)["generation"],1)
    def test_no_stray_temp_after_failed_precommit(self):
        self.write_first()
        head=inspect(self.path)["head_sha256"]
        with self.assertRaises(RuntimeError):
            append(self.path,self.entry(2,head),head,self.issued,"before_replace")
        self.assertFalse(list(self.path.parent.glob(".consumption.json.*.tmp")))
    def test_receipt_survives_full_two_commit_history(self):
        first,head=self.write_first()
        second=self.entry(2,head)
        append(self.path,second,head,self.issued)
        result=inspect(self.path,digest(second),2)
        self.assertEqual(result["ledger"],[first,second])
        self.assertFalse(result["independent_custody_verified"])

if __name__=="__main__":unittest.main()
