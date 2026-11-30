#!/usr/bin/env python3
"""RUST-194: subprocess signed-evidence archival and exact replay parity cases."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test_succession_quorum_rust191 import QuorumCases
from evidence_archive_rust194 import ZERO,load_archive,replay_archive,digest

WORKER=Path(__file__).resolve().with_name("evidence_archive_rust194.py")

class ArchiveCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):QuorumCases.setUpClass()
    @classmethod
    def tearDownClass(cls):QuorumCases.tearDownClass()
    def setUp(self):
        self.fixture=QuorumCases("test_three_historical_signers_hold")
        self.fixture.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust194-")
        self.root=Path(self.temp.name)
        self.path=self.root/"archive.json"
        self.bundle=self.root/"bundle.json"
        f=self.fixture.fixture.fixture
        self.evidence={"proposals":[{"claim":self.fixture.claim,"ballots":self.fixture.ballots}],
             "prior_claim":f.prior,"absence_claim":f.absence,"registry":f.registry,
             "stable_id":"id-0","pinned_prior":f.pin,"revoked_keys":[]}
        self.save()
    def tearDown(self):
        self.temp.cleanup()
        self.fixture.tearDown()
    def save(self):
        self.bundle.write_text(json.dumps(self.evidence))
    def call(self,operation="archive",head=ZERO):
        return subprocess.run([sys.executable,str(WORKER),operation,
             "--path",str(self.path),"--head",head,"--bundle",str(self.bundle)],
             capture_output=True,text=True,timeout=40)
    def archived(self):
        run=self.call()
        self.assertEqual(run.returncode,0,run.stderr)
        return json.loads(run.stdout)
    def test_commit_full_evidence_and_replay(self):
        result=self.archived()
        self.assertTrue(result["historical_signatures_reverified"])
        self.assertEqual(len(load_archive(self.path)[0]["evidence"]["proposals"][0]["ballots"]),3)
    def test_recovery_rechecks_original_signatures(self):
        head=self.archived()["head_sha256"]
        run=self.call("recover",head)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertTrue(json.loads(run.stdout)["historical_signatures_reverified"])
    def test_tampered_ballot_detected_despite_recomputed_evidence_hash(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path)
        rows[0]["evidence"]["proposals"][0]["ballots"][0]["signature_b64"]="invalid"
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.call("recover",head).returncode,0)
    def test_tampered_replacement_signature_detected(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path)
        rows[0]["evidence"]["proposals"][0]["claim"]["replacement_claim"]["signature_b64"]="invalid"
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.call("recover",head).returncode,0)
    def test_tampered_retiring_signature_detected(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path)
        rows[0]["evidence"]["proposals"][0]["claim"]["old_signature"]="invalid"
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.call("recover",head).returncode,0)
    def test_omitted_ballots_rejected(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path)
        rows[0]["evidence"]["proposals"][0]["ballots"]=[]
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.call("recover",head).returncode,0)
    def test_rewritten_receipt_rejected(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path);rows[0]["receipt"]["successor_key_sha256"]="f"*64
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.call("recover",head).returncode,0)
    def test_evidence_digest_mismatch_rejected(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path);rows[0]["evidence_sha256"]="0"*64
        self.path.write_text(json.dumps(rows))
        r=self.call("recover",head)
        self.assertIn("HISTORICAL_EVIDENCE_DIGEST_CONFLICT",r.stderr)
    def test_deleted_history_fixed_head_rejected(self):
        head=self.archived()["head_sha256"]
        self.path.unlink()
        r=self.call("recover",head)
        self.assertIn("EXTERNALLY_PINNED_HEAD_CONFLICT",r.stderr)
    def test_rollback_without_outside_pin_not_proven(self):
        self.archived();self.path.unlink()
        r=self.call("recover")
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertFalse(json.loads(r.stdout)["external_custody_verified"])
    def test_interrupted_write_does_not_publish(self):
        r=self.call("crash-before-replace")
        self.assertEqual(r.returncode,74,r.stderr)
        self.assertFalse(self.path.exists())
    def test_racing_writers_only_one_persists(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:self.call(),range(2)))
        self.assertEqual(sum(v.returncode==0 for v in outcomes),1)
        self.assertEqual(len(load_archive(self.path)),1)
    def test_contested_claims_not_archived_as_winner(self):
        second=self.fixture.fixture.make_claim(nonce="f"*64)
        self.evidence["proposals"].append({"claim":second,
             "ballots":self.fixture.make_ballots(second)})
        self.save()
        result=self.call()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(json.loads(result.stdout)["written"])
        self.assertFalse(self.path.exists())
    def test_unsigned_ballot_rejected_before_archival(self):
        self.evidence["proposals"][0]["ballots"][0]["signature_b64"]="invalid"
        self.save()
        self.assertNotEqual(self.call().returncode,0)
        self.assertFalse(self.path.exists())
    def test_corrupted_json_fails_closed(self):
        self.path.write_text("[bad")
        self.assertIn("CORRUPT_EVIDENCE_ARCHIVE",self.call("recover").stderr)
    def test_epoch_schema_injection_rejected(self):
        head=self.archived()["head_sha256"]
        rows=load_archive(self.path)
        rows[0]["evidence"]["external_finality"]=True
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertIn("INCOMPLETE_HISTORICAL_EVIDENCE",self.call("recover",head).stderr)

if __name__=="__main__":
    unittest.main()
