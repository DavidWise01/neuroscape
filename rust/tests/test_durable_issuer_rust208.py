#!/usr/bin/env python3
"""RUST-208 signed-evidence retention, restart replay and concurrent writer tests."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test_controller_issuance_rust207 import IssuerCases
from durable_issuer_rust208 import GENESIS,load

WORKER=Path(__file__).resolve().with_name("durable_issuer_rust208.py")
class DurableIssuerCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):IssuerCases.setUpClass()
    @classmethod
    def tearDownClass(cls):IssuerCases.tearDownClass()
    def setUp(self):
        self.fixture=IssuerCases("test_three_signed_issuers_prepare_hold")
        self.fixture.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust208-")
        self.path=Path(self.temp.name)/"issuer-evidence.json"
        self.bundle=Path(self.temp.name)/"signed-evidence.json"
        f=self.fixture;b=f.base
        self.data={"sessions":copy.deepcopy(b.base.sessions),
                   "session_head":b.base.pin,
                   "attestations":copy.deepcopy(b.attestations),
                   "controller_roots":copy.deepcopy(b.roots),
                   "challenges":copy.deepcopy(b.challenges),
                   "prior_challenges":copy.deepcopy(b.parents),
                   "issued":copy.deepcopy(f.envelopes),
                   "issuer_roots":copy.deepcopy(f.roots)}
        self.save()
    def tearDown(self):
        self.temp.cleanup();self.fixture.tearDown()
    def save(self):self.bundle.write_text(json.dumps(self.data),encoding="utf-8")
    def worker(self,op="append",head=GENESIS):
        return subprocess.run([sys.executable,str(WORKER),op,
              "--path",str(self.path),"--head",head,"--evidence",str(self.bundle)],
              capture_output=True,text=True,timeout=45)
    def commit(self):
        result=self.worker()
        self.assertEqual(result.returncode,0,result.stderr)
        return json.loads(result.stdout)
    def test_atomic_retains_all_signed_issuers(self):
        r=self.commit()
        self.assertTrue(r["written"])
        self.assertEqual(len(load(self.path)[0]["evidence"]["issued"]),3)
        self.assertFalse(r["recovery_authorized"])
    def test_restart_rechecks_all_ed25519_signatures(self):
        head=self.commit()["head_sha256"]
        result=self.worker("recover",head)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue(json.loads(result.stdout)["historical_issuer_and_controller_signatures_reverified"])
    def test_recomputed_digest_does_not_hide_forged_issuer(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path);rows[0]["evidence"]["issued"][0]["signature_b64"]="forged"
        from publication_sessions_rust205 import digest
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.worker("recover",head).returncode,0)
    def test_recomputed_digest_does_not_hide_forged_controller(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path);rows[0]["evidence"]["attestations"][1]["signature_b64"]="forged"
        from publication_sessions_rust205 import digest
        rows[0]["evidence_sha256"]=digest(rows[0]["evidence"])
        self.path.write_text(json.dumps(rows))
        self.assertNotEqual(self.worker("recover",head).returncode,0)
    def test_modified_consumption_receipt_rejected(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path);rows[0]["consumptions"][0]["issuer_receipt_sha256"]="f"*64
        self.path.write_text(json.dumps(rows))
        self.assertIn("SIGNED_ISSUER_REPLAY_DIVERGENCE",self.worker("recover",head).stderr)
    def test_missing_history_fixed_head_rejected(self):
        head=self.commit()["head_sha256"]
        self.path.unlink()
        self.assertIn("FIXED_ISSUER_CONSUMPTION_HEAD_CONFLICT",self.worker("recover",head).stderr)
    def test_local_repin_does_not_prove_external_custody(self):
        self.commit();self.path.unlink()
        result=self.worker("recover",GENESIS)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(json.loads(result.stdout)["independent_custody_verified"])
    def test_crash_before_replace_no_archive_published(self):
        result=self.worker("crash-before-replace")
        self.assertEqual(result.returncode,78,result.stderr)
        self.assertFalse(self.path.exists())
    def test_competing_consumers_one_commit(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:self.worker(),range(2)))
        self.assertEqual(sum(r.returncode==0 for r in results),1)
        self.assertEqual(len(load(self.path)),1)
    def test_stale_expected_head_rejected(self):
        self.commit()
        self.assertIn("FIXED_ISSUER_CONSUMPTION_HEAD_CONFLICT",self.worker().stderr)
    def test_forged_signed_issuer_blocks_write(self):
        self.data["issued"][0]["signature_b64"]="forged"
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_forged_signed_controller_blocks_write(self):
        self.data["attestations"][0]["signature_b64"]="forged"
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_shared_issuer_root_blocks_write(self):
        self.data["issuer_roots"]["issuer-1"]=self.data["issuer_roots"]["issuer-0"]
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_corrupt_existing_archive_fails_closed(self):
        self.path.write_text("{broken",encoding="utf-8")
        self.assertIn("CORRUPT_ISSUER_EVIDENCE_ARCHIVE",self.worker("recover").stderr)
    def test_extra_record_field_rejected(self):
        head=self.commit()["head_sha256"]
        rows=load(self.path);rows[0]["recovery_authorized"]=True
        self.path.write_text(json.dumps(rows))
        self.assertIn("INVALID_ISSUER_EVIDENCE_RECORD",self.worker("recover",head).stderr)
    def test_signed_issuer_identity_change_detected(self):
        self.data["issued"][0]["issue"]["issuer_id"]="substituted"
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_nonfinal_commit_never_confers_recovery_authority(self):
        self.assertFalse(self.commit()["recovery_authorized"])
if __name__=="__main__":unittest.main()
