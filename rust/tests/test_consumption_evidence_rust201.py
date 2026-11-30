#!/usr/bin/env python3
"""RUST-201: signed evidence durability, recovery and adversarial replay tests."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test_atomic_challenge_rust200 import AtomicChallengeCases
from consumption_evidence_rust201 import GENESIS,load

WORKER=Path(__file__).resolve().with_name("consumption_evidence_rust201.py")
class SignedEvidenceCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):AtomicChallengeCases.setUpClass()
    @classmethod
    def tearDownClass(cls):AtomicChallengeCases.tearDownClass()
    def setUp(self):
        self.base=AtomicChallengeCases("test_atomic_signed_consumption_is_hold")
        self.base.setUp()
        self.tmp=tempfile.TemporaryDirectory(prefix="rust201-")
        self.path=Path(self.tmp.name)/"evidence.json"
        self.bundle=Path(self.tmp.name)/"bundle.json"
        self.payload=copy.deepcopy(self.base.data)
        self.save()
    def tearDown(self):
        self.tmp.cleanup();self.base.tearDown()
    def save(self):self.bundle.write_text(json.dumps(self.payload))
    def run_worker(self,op="append",head=GENESIS):
        return subprocess.run([sys.executable,str(WORKER),op,"--path",str(self.path),
             "--head",head,"--bundle",str(self.bundle)],
             capture_output=True,text=True,timeout=45)
    def commit(self):
        r=self.run_worker()
        self.assertEqual(r.returncode,0,r.stderr)
        return json.loads(r.stdout)
    def test_complete_signed_evidence_retained(self):
        r=self.commit()
        self.assertTrue(r["written"])
        self.assertEqual(len(load(self.path)[0]["evidence"]["envelopes"]),4)
        self.assertFalse(r["recovery_authorized"])
    def test_after_restart_reauthenticates_history(self):
        head=self.commit()["head_sha256"]
        r=self.run_worker("recover",head)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertTrue(json.loads(r.stdout)["historical_signatures_reverified"])
    def test_recomputed_digest_cannot_hide_forged_issuer_signature(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path)
        rows[0]["evidence"]["envelopes"][0]["signature_b64"]="forged"
        from issued_challenge_rust199 import digest
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.run_worker("recover",head).returncode,0)
    def test_recomputed_digest_cannot_hide_forged_witness_signature(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path)
        rows[0]["evidence"]["chains"]["witness-0"][-1]["signature_b64"]="forged"
        from issued_challenge_rust199 import digest
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.run_worker("recover",head).returncode,0)
    def test_changed_consumption_rejected(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path);rows[0]["consumptions"][0]["receipt_sha256"]="f"*64
        self.path.write_text(json.dumps(rows))
        self.assertIn("EVIDENCE_CONSUMPTION_REPLAY_DIVERGENCE",self.run_worker("recover",head).stderr)
    def test_deleted_history_detected_with_fixed_head(self):
        head=self.commit()["head_sha256"]
        self.path.unlink()
        self.assertIn("FIXED_CONSUMPTION_HEAD_CONFLICT",self.run_worker("recover",head).stderr)
    def test_external_pin_replaced_locally_not_proof(self):
        self.commit();self.path.unlink()
        r=self.run_worker("recover",GENESIS)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertFalse(json.loads(r.stdout)["independent_custody_verified"])
    def test_crash_before_replace_no_publish(self):
        r=self.run_worker("crash-before-replace")
        self.assertEqual(r.returncode,76,r.stderr)
        self.assertFalse(self.path.exists())
    def test_competing_writers_single_commit(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:self.run_worker(),range(2)))
        self.assertEqual(sum(r.returncode==0 for r in results),1)
        self.assertEqual(len(load(self.path)),1)
    def test_stale_starting_inventory_rejected(self):
        self.commit()
        self.assertIn("FIXED_CONSUMPTION_HEAD_CONFLICT",self.run_worker().stderr)
    def test_corrupt_archive_fails_closed(self):
        self.path.write_text("[bad")
        self.assertIn("CORRUPT_CONSUMPTION_EVIDENCE",self.run_worker("recover").stderr)
    def test_unknown_archive_fields_rejected(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path);rows[0]["authority"]=True
        self.path.write_text(json.dumps(rows))
        self.assertIn("INVALID_EVIDENCE_BATCH",self.run_worker("recover",head).stderr)
    def test_missing_witness_quorum_does_not_write(self):
        self.payload["chains"]={"witness-0":self.payload["chains"]["witness-0"]}
        self.save()
        r=self.run_worker()
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertFalse(json.loads(r.stdout)["written"])
        self.assertFalse(self.path.exists())
    def test_invalid_issuer_rejected_before_commit(self):
        self.payload["envelopes"][0]["signature_b64"]="forged"
        self.save()
        self.assertNotEqual(self.run_worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_local_highwater_does_not_grant_authority(self):
        r=self.commit()
        self.assertFalse(r["independent_custody_verified"])
if __name__=="__main__":unittest.main()
