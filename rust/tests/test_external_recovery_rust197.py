#!/usr/bin/env python3
"""RUST-197 real Ed25519 external recovery receipt survivability tests."""
import base64
import copy
import hashlib
import subprocess
import unittest
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from external_recovery_rust197 import GENESIS,receipt,verify_receipts,observe_external_recovery
from test_custody_survivability_rust196 import CustodyCases

class RecoveryReceiptCases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):CustodyCases.setUpClass()
    @classmethod
    def tearDownClass(cls):CustodyCases.tearDownClass()
    def setUp(self):
        self.fixture=CustodyCases("test_four_witnesses_hold_for_independence")
        self.fixture.setUp()
        self.registry=self.fixture.registry
        self.prior={f"witness-{i}":GENESIS for i in range(4)}
        self.claims=self.fixture.claims
        self.attestations=[self.attest(i) for i in range(4)]
    def tearDown(self):self.fixture.tearDown()
    def attest(self,i,**overrides):
        cid=f"witness-{i}"
        data=self.registry["witnesses"][cid]
        values={"custodian_id":cid,"controller_id":data["controller_id"],
                "domain_id":data["domain_id"],"anchor_sha256":data["anchor_sha256"],
                "recovery_epoch":1,"previous_receipt_sha256":self.prior[cid],
                "nonce_sha256":f"{i+101:064x}"}
        values.update(overrides)
        doc=receipt(**values)
        root=self.fixture.base.base.root
        message=root/f"recovery-{i}.bin"
        signed=root/f"recovery-{i}.sig"
        message.write_bytes(canonical(doc))
        subprocess.run(["openssl","pkeyutl","-sign","-inkey",
            str(self.fixture.base.keys[i][0]),"-rawin","-in",str(message),
            "-out",str(signed)],check=True,capture_output=True)
        return {"receipt":doc,"public_key_pem":self.fixture.base.keys[i][1],
                "signature_b64":base64.b64encode(signed.read_bytes()).decode()}
    def verify(self,attestations=None):
        return verify_receipts(self.attestations if attestations is None else attestations,
                               self.registry,self.prior)
    def observe(self,attestations=None,claims=None):
        return observe_external_recovery(self.fixture.base.base.path,
              self.claims if claims is None else claims,
              self.attestations if attestations is None else attestations,
              self.registry,self.prior)
    def test_four_signed_receipts_still_hold(self):
        result=self.verify()
        self.assertEqual(result["status"],"HOLD_RECOVERY_RECEIPT_QUORUM_PROVENANCE_UNVERIFIED")
        self.assertFalse(result["independent_custody_verified"])
        self.assertFalse(result["recovery_authorized"])
    def test_complete_archive_replay_with_receipts(self):
        result=self.observe()
        self.assertTrue(result["archive_replay_verified"])
        self.assertFalse(result["recovery_authorized"])
    def test_one_lost_witness_quorum_survives(self):
        result=self.verify(self.attestations[:3])
        self.assertEqual(result["missing"],["witness-3"])
        self.assertEqual(result["candidate"]["eligible"],3)
    def test_majority_lost_no_authorization(self):
        result=self.verify(self.attestations[:1])
        self.assertIsNone(result["candidate"])
        self.assertFalse(result["recovery_authorized"])
    def test_two_left_no_archive_read_promotion(self):
        self.fixture.base.base.path.unlink()
        result=self.observe(self.attestations[:2],self.claims[:2])
        self.assertFalse(result["archive_replay_verified"])
    def test_compromised_key_excluded(self):
        self.registry["witnesses"]["witness-3"]["compromised"]=True
        result=self.verify()
        self.assertEqual(result["candidate"]["eligible"],3)
    def test_two_compromised_keys_fail(self):
        for i in (2,3):
            self.registry["witnesses"][f"witness-{i}"]["compromised"]=True
        self.assertIsNone(self.verify()["candidate"])
    def test_shared_controller_not_independent(self):
        self.registry["witnesses"]["witness-2"]["controller_id"]="operator-1"
        self.attestations[2]=self.attest(2,controller_id="operator-1")
        self.assertIsNone(self.verify(self.attestations[:3])["candidate"])
    def test_recycled_prior_pin_rejected(self):
        self.prior["witness-0"]="f"*64
        with self.assertRaisesRegex(ValueError,"RECOVERY_RECEIPT_PIN_CONFLICT"):
            self.verify()
    def test_forged_receipt_signature_rejected(self):
        self.attestations[0]["signature_b64"]="forged"
        with self.assertRaises(ValueError):self.verify()
    def test_reused_nonce_rejected(self):
        self.attestations[2]=self.attest(2,nonce_sha256=f"{102:064x}")
        with self.assertRaisesRegex(ValueError,"REPLAYED_RECOVERY_NONCE"):
            self.verify()
    def test_renamed_controller_claim_rejected(self):
        self.attestations[0]=self.attest(0,controller_id="fake-controller")
        with self.assertRaisesRegex(ValueError,"CUSTODY_PROVENANCE_REGISTRY_MISMATCH"):
            self.verify()
    def test_anchor_substitution_rejected(self):
        self.attestations[1]=self.attest(1,anchor_sha256="f"*64)
        with self.assertRaisesRegex(ValueError,"RECOVERY_ANCHOR_SUBSTITUTION"):
            self.verify()
    def test_duplicate_witness_rejected(self):
        self.attestations[3]=copy.deepcopy(self.attestations[0])
        with self.assertRaisesRegex(ValueError,"DUPLICATE_OR_UNREGISTERED_RECOVERY_WITNESS"):
            self.verify()
    def test_external_receipt_epoch_fork_retained(self):
        self.attestations[3]=self.attest(3,recovery_epoch=2)
        result=self.verify()
        self.assertEqual(result["status"],"HOLD_CONFLICTING_SIGNED_RECOVERY_RECEIPTS")
        self.assertEqual(len(result["branches"]),2)
    def test_local_replacement_detected_on_replay(self):
        self.fixture.base.base.path.write_text("[]")
        with self.assertRaises(ValueError):self.observe()
    def test_missing_external_pin_rejected(self):
        del self.prior["witness-3"]
        with self.assertRaisesRegex(ValueError,"MISSING_INDEPENDENT_PRIOR_PINS"):
            self.verify()
    def test_recovery_epoch_zero_rejected(self):
        with self.assertRaisesRegex(ValueError,"INVALID_RECOVERY_EPOCH"):
            self.attest(1,recovery_epoch=0)
if __name__=="__main__":unittest.main()
