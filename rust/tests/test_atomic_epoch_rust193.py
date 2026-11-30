#!/usr/bin/env python3
"""RUST-193: separate-process atomic epoch persistence, recovery and conflict tests."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test_succession_quorum_rust191 import QuorumCases
from atomic_epoch_rust193 import ZERO,load_epochs,atomic_prepare,recover_epochs

WORKER=Path(__file__).resolve().with_name("atomic_epoch_rust193.py")

class EpochPersistenceCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):QuorumCases.setUpClass()
    @classmethod
    def tearDownClass(cls):QuorumCases.tearDownClass()
    def setUp(self):
        self.fixture=QuorumCases("test_three_historical_signers_hold")
        self.fixture.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust193-test-")
        self.root=Path(self.tmp.name)
        self.path=self.root/"epochs.json"
        self.bundle=self.root/"signed.json"
        f=self.fixture.fixture.fixture
        self.data={"proposals":[{"claim":self.fixture.claim,"ballots":self.fixture.ballots}],
                   "prior_claim":f.prior,"absence_claim":f.absence,"registry":f.registry,
                   "stable_id":"id-0","pinned_prior":f.pin,"revoked_keys":[]}
        self.save()
    def tearDown(self):
        self.tmp.cleanup()
        self.fixture.tearDown()
    def save(self):
        self.bundle.write_text(json.dumps(self.data))
    def run_worker(self,action="prepare",head=ZERO):
        return subprocess.run([sys.executable,str(WORKER),action,"--path",str(self.path),
               "--head",head,"--bundle",str(self.bundle)],capture_output=True,text=True,timeout=25)
    def committed(self):
        result=self.run_worker()
        self.assertEqual(result.returncode,0,result.stderr)
        return json.loads(result.stdout)
    def test_fresh_process_persists_prepared_epoch(self):
        r=self.committed()
        self.assertEqual(r["status"],"HOLD_LOCALLY_PERSISTED_EPOCH_NOT_FINAL")
        self.assertTrue(r["written"])
        self.assertFalse(r["succession_finality_verified"])
    def test_fresh_process_recovery_at_fixed_head(self):
        head=self.committed()["head_sha256"]
        recovery=self.run_worker("recover",head)
        self.assertEqual(recovery.returncode,0,recovery.stderr)
        self.assertEqual(json.loads(recovery.stdout)["records"],1)
    def test_crash_before_replace_preserves_empty_history(self):
        r=self.run_worker("crash-before-replace")
        self.assertEqual(r.returncode,73,r.stderr)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.run_worker("recover").returncode,0)
    def test_crash_before_replace_preserves_existing_history(self):
        head=self.committed()["head_sha256"]
        before=self.path.read_bytes()
        r=self.run_worker("crash-before-replace",head)
        self.assertNotEqual(r.returncode,0)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.run_worker("recover",head).returncode,0)
    def test_stale_writer_rejected(self):
        self.committed()
        r=self.run_worker("prepare",ZERO)
        self.assertNotEqual(r.returncode,0)
        self.assertIn("EXTERNALLY_PINNED_HEAD_CONFLICT",r.stderr)
    def test_two_processes_same_head_only_one_writes(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:self.run_worker(),range(2)))
        self.assertEqual(sum(x.returncode==0 for x in results),1)
        self.assertEqual(len(load_epochs(self.path)),1)
    def test_missing_history_below_fixed_head_rejected(self):
        head=self.committed()["head_sha256"]
        self.path.unlink()
        r=self.run_worker("recover",head)
        self.assertNotEqual(r.returncode,0)
        self.assertIn("EXTERNALLY_PINNED_HEAD_CONFLICT",r.stderr)
    def test_rewritten_receipt_rejected(self):
        head=self.committed()["head_sha256"]
        entries=load_epochs(self.path)
        entries[0]["successor_key_sha256"]="f"*64
        self.path.write_text(json.dumps(entries))
        r=self.run_worker("recover",head)
        self.assertNotEqual(r.returncode,0)
        self.assertIn("REWRITTEN_EPOCH_ANCESTRY",r.stderr)
    def test_corrupt_storage_fails_closed(self):
        self.path.write_text("[broken")
        r=self.run_worker("recover")
        self.assertNotEqual(r.returncode,0)
        self.assertIn("CORRUPT_EPOCH_STORAGE",r.stderr)
    def test_storage_schema_fails_closed(self):
        self.path.write_text('{"bad":true}')
        r=self.run_worker("recover")
        self.assertNotEqual(r.returncode,0)
        self.assertIn("INVALID_EPOCH_STORAGE_SCHEMA",r.stderr)
    def test_competing_signed_successions_retained_no_write(self):
        second=self.fixture.fixture.make_claim(nonce="f"*64)
        ballots=self.fixture.make_ballots(second)
        self.data["proposals"].append({"claim":second,"ballots":ballots})
        self.save()
        out=self.run_worker()
        self.assertEqual(out.returncode,0,out.stderr)
        result=json.loads(out.stdout)
        self.assertEqual(result["status"],"HOLD_CONTESTED_EPOCH")
        self.assertFalse(result["written"])
        self.assertEqual(len(result["branches"]),2)
        self.assertFalse(self.path.exists())
    def test_revoked_successor_rejected(self):
        self.data["revoked_keys"]=[self.fixture.fixture.fixture.base.keys[3][2]]
        self.save()
        r=self.run_worker()
        self.assertNotEqual(r.returncode,0)
        self.assertIn("REVOKED_SUCCESSOR_KEY",r.stderr)
    def test_insufficient_quorum_no_write(self):
        self.data["proposals"][0]["ballots"]=self.fixture.ballots[:2]
        self.save()
        out=self.run_worker()
        self.assertEqual(out.returncode,0,out.stderr)
        self.assertEqual(json.loads(out.stdout)["status"],"HOLD_INSUFFICIENT_EPOCH_QUORUM")
        self.assertFalse(self.path.exists())
    def test_recovery_does_not_reverify_discarded_signature_evidence(self):
        head=self.committed()["head_sha256"]
        out=self.run_worker("recover",head)
        self.assertFalse(json.loads(out.stdout)["historical_signatures_reverified"])
    def test_invalid_signed_ballot_rejected_before_write(self):
        self.data["proposals"][0]["ballots"][0]["signature_b64"]="bad"
        self.save()
        r=self.run_worker()
        self.assertNotEqual(r.returncode,0)
        self.assertFalse(self.path.exists())
    def test_local_rollback_without_external_pin_is_not_proven(self):
        self.committed()
        self.path.unlink()
        out=self.run_worker("recover",ZERO)
        self.assertEqual(out.returncode,0,out.stderr)
        self.assertFalse(json.loads(out.stdout)["external_custody_verified"])
if __name__=="__main__":
    unittest.main()
