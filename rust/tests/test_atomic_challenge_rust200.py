#!/usr/bin/env python3
"""RUST-200 real Ed25519 signed recovery consumption under process contention."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from test_issued_challenge_rust199 import ChallengeCases
from atomic_challenge_rust200 import GENESIS,read_history,atomic_consume,recover_consumption

WORKER=Path(__file__).resolve().with_name("atomic_challenge_rust200.py")

class AtomicChallengeCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):ChallengeCases.setUpClass()
    @classmethod
    def tearDownClass(cls):ChallengeCases.tearDownClass()
    def setUp(self):
        self.fixture=ChallengeCases("test_signed_issuance_prepares_no_finality")
        self.fixture.setUp()
        self.temp=tempfile.TemporaryDirectory(prefix="rust200-")
        self.root=Path(self.temp.name)
        self.path=self.root/"consumed.json"
        self.bundle=self.root/"signed-recovery.json"
        f=self.fixture
        self.data={"chains":f.base.chains,"registry":f.base.registry,
                   "fixed_predecessors":f.base.pins,
                   "envelopes":f.envelopes,"trusted_issuers":f.issuers}
        self.save()
    def tearDown(self):
        self.temp.cleanup()
        self.fixture.tearDown()
    def save(self):
        self.bundle.write_text(json.dumps(self.data),encoding="utf-8")
    def worker(self,operation="consume",head=GENESIS):
        return subprocess.run([sys.executable,str(WORKER),operation,
            "--path",str(self.path),"--head",head,"--bundle",str(self.bundle)],
            capture_output=True,text=True,timeout=45)
    def committed(self):
        outcome=self.worker()
        self.assertEqual(outcome.returncode,0,outcome.stderr)
        return json.loads(outcome.stdout)
    def test_atomic_signed_consumption_is_hold(self):
        result=self.committed()
        self.assertEqual(result["status"],"HOLD_ATOMIC_CONSUMPTION_RECORDED_NOT_AUTHORIZED")
        self.assertEqual(result["new_entries"],4)
        self.assertFalse(result["recovery_authorized"])
    def test_recovery_matches_external_head(self):
        head=self.committed()["head_sha256"]
        result=self.worker("recover",head)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)["records"],4)
    def test_crash_before_replace_does_not_publish(self):
        result=self.worker("crash-before-replace")
        self.assertEqual(result.returncode,75,result.stderr)
        self.assertFalse(self.path.exists())
    def test_two_process_consumers_one_wins(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(lambda _:self.worker(),range(2)))
        self.assertEqual(sum(x.returncode==0 for x in outcomes),1)
        self.assertEqual(len(read_history(self.path)),4)
    def test_stale_expected_head_rejected(self):
        self.committed()
        duplicate=self.worker()
        self.assertNotEqual(duplicate.returncode,0)
        self.assertIn("FIXED_CONSUMPTION_HEAD_CONFLICT",duplicate.stderr)
    def test_reuse_after_advancing_highwater_rejected(self):
        head=self.committed()["head_sha256"]
        # Even when re-signed with an updated issue reference, used nonce stays blocked.
        self.fixture.head=head
        self.fixture.history=read_history(self.path)
        self.data["envelopes"]=[self.fixture.envelope(i) for i in range(4)]
        self.save()
        again=self.worker(head=head)
        self.assertNotEqual(again.returncode,0)
        self.assertIn("CHALLENGE_ALREADY_CONSUMED",again.stderr)
    def test_rollback_with_fixed_head_rejected(self):
        head=self.committed()["head_sha256"]
        self.path.unlink()
        result=self.worker("recover",head)
        self.assertIn("FIXED_CONSUMPTION_HEAD_CONFLICT",result.stderr)
    def test_local_repin_cannot_prove_rollback(self):
        self.committed()
        self.path.unlink()
        result=self.worker("recover",GENESIS)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(json.loads(result.stdout)["independent_custody_verified"])
    def test_tampered_ledger_entry_rejected(self):
        head=self.committed()["head_sha256"]
        rows=read_history(self.path)
        rows[0]["receipt_sha256"]="f"*64
        self.path.write_text(json.dumps(rows))
        result=self.worker("recover",head)
        self.assertIn("CONSUMPTION_CHAIN_REWRITE",result.stderr)
    def test_partial_witness_loss_still_audited(self):
        del self.data["chains"]["witness-3"]
        self.save()
        result=self.committed()
        self.assertEqual(result["new_entries"],3)
    def test_majority_witness_loss_holds_without_write(self):
        self.data["chains"]={"witness-0":self.data["chains"]["witness-0"]}
        self.save()
        result=self.worker()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(json.loads(result.stdout)["written"])
        self.assertFalse(self.path.exists())
    def test_forged_issuer_signature_does_not_write(self):
        self.data["envelopes"][0]["signature_b64"]="forged"
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_forged_witness_signature_does_not_write(self):
        self.data["chains"]["witness-0"][1]["signature_b64"]="forged"
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_wrong_prior_consumption_head_does_not_write(self):
        self.data["envelopes"][0]["issue"]["prior_consumption_head_sha256"]="f"*64
        self.save()
        self.assertNotEqual(self.worker().returncode,0)
        self.assertFalse(self.path.exists())
    def test_missing_original_history_fails_closed(self):
        self.path.write_text("not json",encoding="utf-8")
        result=self.worker("recover")
        self.assertIn("CORRUPT_CONSUMPTION_STORE",result.stderr)
    def test_incorrect_history_schema_fails_closed(self):
        self.path.write_text('{"forged":true}',encoding="utf-8")
        result=self.worker("recover")
        self.assertIn("INVALID_CONSUMPTION_STORE_SCHEMA",result.stderr)
    def test_crash_preserves_preexisting_bytes(self):
        head=self.committed()["head_sha256"]
        original=self.path.read_bytes()
        result=self.worker("crash-before-replace",head)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(self.path.read_bytes(),original)
    def test_nonfinal_recovery_never_claims_issuer_independence(self):
        head=self.committed()["head_sha256"]
        r=self.worker("recover",head)
        self.assertFalse(json.loads(r.stdout)["recovery_authorized"])

if __name__=="__main__":
    unittest.main()
